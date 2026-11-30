/*
 * 动态受保护目录策略缓存与 Fast-Path 短期决策缓存（v3）。
 *
 * 特点：
 *   - 支持变长规则表（PROTECT / OBSERVE / EXCLUDE），按最长前缀优先匹配；
 *   - 支持按文件名通配符（*.env;*.pem 等）过滤；
 *   - 内置 256 槽有界 Fast-Path 缓存，由用户态通过 CacheTtlMs + CacheOpMask 控制。
 */

#include "FileBell.h"

typedef struct _FILEBELL_DIR_RULE {
    ULONG DirId;
    ULONG Kind;
    ULONG OpMask;
    BOOLEAN IsFullNtPath;
    UNICODE_STRING Prefix;
    UNICODE_STRING Patterns;
} FILEBELL_DIR_RULE;

typedef struct _FILEBELL_FAST_CACHE_ENTRY {
    BOOLEAN Valid;
    HANDLE ProcessId;
    ULONG64 ProcessCreateTime;
    ULONG DirId;
    ULONG AllowOpMask;
    ULONG DenyOpMask;
    ULONGLONG AllowExpireTicks;
    ULONGLONG DenyExpireTicks;
    ULONGLONG LastUsedTicks;
} FILEBELL_FAST_CACHE_ENTRY;

#define FILEBELL_FAST_CACHE_SIZE 256

static EX_PUSH_LOCK gPolicyLock;
static FILEBELL_DIR_RULE *gDirRules = NULL;
static WCHAR *gDirTextPool = NULL;
static ULONG gDirRuleCount = 0;
static LONG gProtectRuleCount = 0;
static LONG gConfigFlags = (LONG)FILEBELL_CFG_DEFAULT_FLAGS;
static LONG gRequestTimeoutMs = 35000;
static BOOLEAN gPolicyInitialized = FALSE;

static EX_PUSH_LOCK gFastCacheLock;
static FILEBELL_FAST_CACHE_ENTRY gFastCache[FILEBELL_FAST_CACHE_SIZE];
static LONG64 gFastCacheHits = 0;
static BOOLEAN gFastCacheInitialized = FALSE;

static BOOLEAN IsDevicePrefix(_In_ PCUNICODE_STRING Prefix)
{
    static const UNICODE_STRING kDevicePrefix = RTL_CONSTANT_STRING(L"\\Device\\");
    return RtlPrefixUnicodeString(&kDevicePrefix, Prefix, TRUE);
}

NTSTATUS FileBellPolicyInitialize(VOID)
{
    if (gPolicyInitialized) {
        return STATUS_SUCCESS;
    }

    FltInitializePushLock(&gPolicyLock);
    FltInitializePushLock(&gFastCacheLock);
    RtlZeroMemory(gFastCache, sizeof(gFastCache));
    gDirRules = NULL;
    gDirTextPool = NULL;
    gDirRuleCount = 0;
    InterlockedExchange(&gProtectRuleCount, 0);
    InterlockedExchange(&gConfigFlags, (LONG)FILEBELL_CFG_DEFAULT_FLAGS);
    InterlockedExchange(&gRequestTimeoutMs, 35000);
    InterlockedExchange64(&gFastCacheHits, 0);
    gPolicyInitialized = TRUE;
    gFastCacheInitialized = TRUE;
    return STATUS_SUCCESS;
}

VOID FileBellPolicyUninitialize(VOID)
{
    FILEBELL_DIR_RULE *oldRules = NULL;
    WCHAR *oldPool = NULL;

    if (!gPolicyInitialized) {
        return;
    }

    FltAcquirePushLockExclusive(&gPolicyLock);
    oldRules = gDirRules;
    oldPool = gDirTextPool;
    gDirRules = NULL;
    gDirTextPool = NULL;
    gDirRuleCount = 0;
    InterlockedExchange(&gProtectRuleCount, 0);
    gPolicyInitialized = FALSE;
    FltReleasePushLock(&gPolicyLock);

    if (oldRules != NULL) {
        ExFreePoolWithTag(oldRules, FILEBELL_POOL_TAG);
    }
    if (oldPool != NULL) {
        ExFreePoolWithTag(oldPool, FILEBELL_POOL_TAG);
    }

    FltAcquirePushLockExclusive(&gFastCacheLock);
    RtlZeroMemory(gFastCache, sizeof(gFastCache));
    gFastCacheInitialized = FALSE;
    FltReleasePushLock(&gFastCacheLock);

    FltDeletePushLock(&gFastCacheLock);
    FltDeletePushLock(&gPolicyLock);
}

NTSTATUS FileBellPolicyReplaceConfig(_In_reads_bytes_(BufLen) const UCHAR *Buf,
                                     _In_ ULONG BufLen)
{
    const FILEBELL_SYNC_CONFIG_HEADER *hdr;
    ULONG ruleCount;
    ULONG offset;
    ULONG i;
    SIZE_T totalChars = 0;
    LONG protectCount = 0;
    ULONG timeoutMs;
    FILEBELL_DIR_RULE *newRules = NULL;
    WCHAR *newPool = NULL;
    FILEBELL_DIR_RULE *oldRules = NULL;
    WCHAR *oldPool = NULL;
    SIZE_T poolCursor = 0;

    if (!gPolicyInitialized || Buf == NULL || BufLen < sizeof(FILEBELL_SYNC_CONFIG_HEADER)) {
        return STATUS_INVALID_PARAMETER;
    }

    hdr = (const FILEBELL_SYNC_CONFIG_HEADER *)Buf;
    if (hdr->Header.Version != FILEBELL_PROTOCOL_VERSION ||
        hdr->Header.Type != FILEBELL_MSG_SYNC_CONFIG ||
        hdr->Header.Size != BufLen ||
        hdr->RuleCount > FILEBELL_MAX_SYNC_RULES) {
        return STATUS_INVALID_PARAMETER;
    }

    ruleCount = hdr->RuleCount;
    offset = sizeof(FILEBELL_SYNC_CONFIG_HEADER);

    /* 第一遍：严格校验每条变长记录边界并累计所需 UTF-16 字符池大小 */
    for (i = 0; i < ruleCount; i++) {
        const FILEBELL_SYNC_RULE_RECORD *rec;
        SIZE_T minPayloadBytes;

        if (offset > BufLen || (BufLen - offset) < sizeof(FILEBELL_SYNC_RULE_RECORD)) {
            return STATUS_INVALID_PARAMETER;
        }
        rec = (const FILEBELL_SYNC_RULE_RECORD *)(Buf + offset);
        if (rec->RecordSize < sizeof(FILEBELL_SYNC_RULE_RECORD) ||
            (rec->RecordSize % 8) != 0 ||
            rec->RecordSize > (BufLen - offset)) {
            return STATUS_INVALID_PARAMETER;
        }
        if (rec->PathChars == 0 ||
            rec->PathChars > FILEBELL_MAX_RULE_PATH_CHARS ||
            rec->PatternChars > FILEBELL_MAX_RULE_PATTERN_CHARS) {
            return STATUS_INVALID_PARAMETER;
        }

        minPayloadBytes = sizeof(FILEBELL_SYNC_RULE_RECORD) +
            ((SIZE_T)rec->PathChars + 1 + (SIZE_T)rec->PatternChars + 1) * sizeof(WCHAR);
        if (minPayloadBytes > rec->RecordSize) {
            return STATUS_INVALID_PARAMETER;
        }

        totalChars += (SIZE_T)rec->PathChars + 1 + (SIZE_T)rec->PatternChars + 1;
        offset += rec->RecordSize;
    }

    if (ruleCount > 0) {
        newRules = (FILEBELL_DIR_RULE *)ExAllocatePool2(
            POOL_FLAG_PAGED,
            (SIZE_T)ruleCount * sizeof(FILEBELL_DIR_RULE),
            FILEBELL_POOL_TAG);
        newPool = (WCHAR *)ExAllocatePool2(
            POOL_FLAG_PAGED,
            totalChars * sizeof(WCHAR),
            FILEBELL_POOL_TAG);
        if (newRules == NULL || newPool == NULL) {
            if (newRules != NULL) {
                ExFreePoolWithTag(newRules, FILEBELL_POOL_TAG);
            }
            if (newPool != NULL) {
                ExFreePoolWithTag(newPool, FILEBELL_POOL_TAG);
            }
            return STATUS_INSUFFICIENT_RESOURCES;
        }

        offset = sizeof(FILEBELL_SYNC_CONFIG_HEADER);
        for (i = 0; i < ruleCount; i++) {
            const FILEBELL_SYNC_RULE_RECORD *rec =
                (const FILEBELL_SYNC_RULE_RECORD *)(Buf + offset);
            const WCHAR *srcPath = (const WCHAR *)(Buf + offset + sizeof(FILEBELL_SYNC_RULE_RECORD));
            const WCHAR *srcPat = srcPath + rec->PathChars + 1;
            WCHAR *dstPath = newPool + poolCursor;
            WCHAR *dstPat;

            RtlCopyMemory(dstPath, srcPath, (SIZE_T)rec->PathChars * sizeof(WCHAR));
            dstPath[rec->PathChars] = L'\0';
            poolCursor += (SIZE_T)rec->PathChars + 1;

            dstPat = newPool + poolCursor;
            if (rec->PatternChars > 0) {
                RtlCopyMemory(dstPat, srcPat, (SIZE_T)rec->PatternChars * sizeof(WCHAR));
            }
            dstPat[rec->PatternChars] = L'\0';
            poolCursor += (SIZE_T)rec->PatternChars + 1;

            newRules[i].DirId = rec->DirId;
            newRules[i].Kind = rec->Kind;
            newRules[i].OpMask = rec->OpMask & FILEBELL_OPMASK_ALL;

            newRules[i].Prefix.Buffer = dstPath;
            newRules[i].Prefix.Length = (USHORT)(rec->PathChars * sizeof(WCHAR));
            newRules[i].Prefix.MaximumLength = (USHORT)((rec->PathChars + 1) * sizeof(WCHAR));
            newRules[i].IsFullNtPath = IsDevicePrefix(&newRules[i].Prefix);

            newRules[i].Patterns.Buffer = dstPat;
            newRules[i].Patterns.Length = (USHORT)(rec->PatternChars * sizeof(WCHAR));
            newRules[i].Patterns.MaximumLength = (USHORT)((rec->PatternChars + 1) * sizeof(WCHAR));

            if (rec->Kind == FILEBELL_RULE_PROTECT) {
                protectCount++;
            }

            offset += rec->RecordSize;
        }
    }

    timeoutMs = hdr->RequestTimeoutMs;
    if (timeoutMs < 5000) {
        timeoutMs = 5000;
    } else if (timeoutMs > 60000) {
        timeoutMs = 60000;
    }

    FltAcquirePushLockExclusive(&gPolicyLock);
    oldRules = gDirRules;
    oldPool = gDirTextPool;
    gDirRules = newRules;
    gDirTextPool = newPool;
    gDirRuleCount = ruleCount;
    InterlockedExchange(&gProtectRuleCount, protectCount);
    InterlockedExchange(&gConfigFlags, (LONG)hdr->ConfigFlags);
    InterlockedExchange(&gRequestTimeoutMs, (LONG)timeoutMs);
    FltReleasePushLock(&gPolicyLock);

    if (oldRules != NULL) {
        ExFreePoolWithTag(oldRules, FILEBELL_POOL_TAG);
    }
    if (oldPool != NULL) {
        ExFreePoolWithTag(oldPool, FILEBELL_POOL_TAG);
    }

    FileBellFastCacheFlush();
    DbgPrint("FileBell: synced %lu rule(s) (protect=%ld, flags=0x%08X)\n",
             ruleCount, protectCount, hdr->ConfigFlags);
    return STATUS_SUCCESS;
}

BOOLEAN FileBellPolicyHasProtectRules(VOID)
{
    return InterlockedCompareExchange(&gProtectRuleCount, 0, 0) > 0;
}

ULONG FileBellPolicyGetFlags(VOID)
{
    return (ULONG)InterlockedCompareExchange(&gConfigFlags, 0, 0);
}

ULONG FileBellPolicyGetTimeoutMs(VOID)
{
    return (ULONG)InterlockedCompareExchange(&gRequestTimeoutMs, 0, 0);
}

ULONG FileBellPolicyGetRuleCount(VOID)
{
    ULONG count;
    if (!gPolicyInitialized) {
        return 0;
    }
    FltAcquirePushLockShared(&gPolicyLock);
    count = gDirRuleCount;
    FltReleasePushLock(&gPolicyLock);
    return count;
}

static BOOLEAN RuleMatchesPath(_In_ const FILEBELL_DIR_RULE *Rule,
                               _In_ PFLT_FILE_NAME_INFORMATION NameInfo)
{
    if (Rule->IsFullNtPath) {
        return FileBellPathIsUnderPrefix(&NameInfo->Name, &Rule->Prefix);
    }
    return FileBellPathIsUnderPrefix(&NameInfo->ParentDir, &Rule->Prefix) ||
           FileBellPathEqualTrimmed(&NameInfo->ParentDir, &Rule->Prefix);
}

FILEBELL_POLICY FileBellPolicyLookup(_In_ PFLT_FILE_NAME_INFORMATION NameInfo,
                                     _In_ ULONG CreateOptions,
                                     _In_ ULONG OpMask,
                                     _Out_opt_ ULONG *OutDirId)
{
    ULONG i;
    USHORT bestExcludeLen = 0;
    BOOLEAN hasExclude = FALSE;
    const FILEBELL_DIR_RULE *bestRule = NULL;
    FILEBELL_POLICY result = FILEBELL_POLICY_ALLOW;

    if (OutDirId != NULL) {
        *OutDirId = 0;
    }

    if (!gPolicyInitialized || NameInfo == NULL) {
        return FILEBELL_POLICY_ALLOW;
    }

    /* 目录打开本身一律不拦截，防止 Explorer / 索引器卡死 */
    if (FlagOn(CreateOptions, FILE_DIRECTORY_FILE)) {
        return FILEBELL_POLICY_ALLOW;
    }

    /* 没有最终文件名组件（例如仅打开目录句柄 \FileBellTest\）直接放行 */
    if (NameInfo->FinalComponent.Length == 0) {
        return FILEBELL_POLICY_ALLOW;
    }

    FltAcquirePushLockShared(&gPolicyLock);

    for (i = 0; i < gDirRuleCount; i++) {
        const FILEBELL_DIR_RULE *rule = &gDirRules[i];

        if (!RuleMatchesPath(rule, NameInfo)) {
            continue;
        }

        if (rule->Kind == FILEBELL_RULE_EXCLUDE) {
            if (FileBellMatchPatternList(&NameInfo->FinalComponent, &rule->Patterns)) {
                if (!hasExclude || rule->Prefix.Length >= bestExcludeLen) {
                    hasExclude = TRUE;
                    bestExcludeLen = rule->Prefix.Length;
                }
            }
            continue;
        }

        if (rule->Kind == FILEBELL_RULE_PROTECT &&
            !FileBellMatchPatternList(&NameInfo->FinalComponent, &rule->Patterns)) {
            continue;
        }

        if (bestRule == NULL ||
            rule->Prefix.Length > bestRule->Prefix.Length ||
            (rule->Prefix.Length == bestRule->Prefix.Length &&
             rule->Kind == FILEBELL_RULE_PROTECT &&
             bestRule->Kind != FILEBELL_RULE_PROTECT)) {
            bestRule = rule;
        }
    }

    if (bestRule != NULL &&
        (!hasExclude || bestRule->Prefix.Length > bestExcludeLen) &&
        bestRule->Kind == FILEBELL_RULE_PROTECT &&
        (bestRule->OpMask & OpMask) != 0) {
        if (OutDirId != NULL) {
            *OutDirId = bestRule->DirId;
        }
        result = FILEBELL_POLICY_ASK;
    }

    FltReleasePushLock(&gPolicyLock);
    return result;
}

BOOLEAN FileBellFastCacheLookup(_In_ HANDLE ProcessId,
                                _In_ ULONG64 ProcessCreateTime,
                                _In_ ULONG DirId,
                                _In_ ULONG OpMask,
                                _Out_ FILEBELL_DECISION *OutDecision)
{
    ULONGLONG now = 0;
    ULONG startSlot;
    ULONG i;
    BOOLEAN hit = FALSE;

    *OutDecision = FILEBELL_DECISION_DENY;

    if (!gFastCacheInitialized || ProcessId == NULL || DirId == 0 || OpMask == 0) {
        return FALSE;
    }
    if ((FileBellPolicyGetFlags() & FILEBELL_CFG_ENABLE_FAST_CACHE) == 0) {
        return FALSE;
    }

    now = KeQueryUnbiasedInterruptTime();
    startSlot = (ULONG)(((ULONG_PTR)ProcessId ^ (ULONG_PTR)DirId) % FILEBELL_FAST_CACHE_SIZE);

    FltAcquirePushLockShared(&gFastCacheLock);
    for (i = 0; i < 8; i++) {
        ULONG idx = (startSlot + i) % FILEBELL_FAST_CACHE_SIZE;
        FILEBELL_FAST_CACHE_ENTRY *e = &gFastCache[idx];
        if (!e->Valid) {
            continue;
        }
        if (e->ProcessId == ProcessId &&
            e->ProcessCreateTime == ProcessCreateTime &&
            e->DirId == DirId) {
            if ((e->DenyOpMask & OpMask) != 0 && now < e->DenyExpireTicks) {
                *OutDecision = FILEBELL_DECISION_DENY;
                hit = TRUE;
            } else if ((e->AllowOpMask & OpMask) == OpMask && now < e->AllowExpireTicks) {
                *OutDecision = FILEBELL_DECISION_ALLOW_ONCE;
                hit = TRUE;
            }
            break;
        }
    }
    FltReleasePushLock(&gFastCacheLock);

    if (hit) {
        InterlockedIncrement64(&gFastCacheHits);
    }
    return hit;
}

VOID FileBellFastCacheInsert(_In_ HANDLE ProcessId,
                             _In_ ULONG64 ProcessCreateTime,
                             _In_ ULONG DirId,
                             _In_ FILEBELL_DECISION Decision,
                             _In_ ULONG CacheOpMask,
                             _In_ ULONG CacheTtlMs)
{
    ULONGLONG now;
    ULONGLONG expire;
    ULONG startSlot;
    ULONG i;
    ULONG targetIdx = 0;
    BOOLEAN foundExisting = FALSE;
    ULONGLONG oldestTicks = MAXULONG64;

    if (!gFastCacheInitialized || ProcessId == NULL || DirId == 0 ||
        CacheTtlMs == 0 || CacheOpMask == 0) {
        return;
    }
    if ((FileBellPolicyGetFlags() & FILEBELL_CFG_ENABLE_FAST_CACHE) == 0) {
        return;
    }

    if (CacheTtlMs > 300000) {
        CacheTtlMs = 300000;
    }

    now = KeQueryUnbiasedInterruptTime();
    expire = now + ((ULONGLONG)CacheTtlMs * 10000ULL);
    startSlot = (ULONG)(((ULONG_PTR)ProcessId ^ (ULONG_PTR)DirId) % FILEBELL_FAST_CACHE_SIZE);

    FltAcquirePushLockExclusive(&gFastCacheLock);

    for (i = 0; i < 8; i++) {
        ULONG idx = (startSlot + i) % FILEBELL_FAST_CACHE_SIZE;
        FILEBELL_FAST_CACHE_ENTRY *e = &gFastCache[idx];

        if (e->Valid &&
            e->ProcessId == ProcessId &&
            e->ProcessCreateTime == ProcessCreateTime &&
            e->DirId == DirId) {
            targetIdx = idx;
            foundExisting = TRUE;
            break;
        }
        if (!e->Valid || (now >= e->AllowExpireTicks && now >= e->DenyExpireTicks)) {
            targetIdx = idx;
            foundExisting = FALSE;
            break;
        }
        if (e->LastUsedTicks < oldestTicks) {
            oldestTicks = e->LastUsedTicks;
            targetIdx = idx;
        }
    }

    {
        FILEBELL_FAST_CACHE_ENTRY *slot = &gFastCache[targetIdx];
        if (!foundExisting) {
            RtlZeroMemory(slot, sizeof(*slot));
            slot->Valid = TRUE;
            slot->ProcessId = ProcessId;
            slot->ProcessCreateTime = ProcessCreateTime;
            slot->DirId = DirId;
        }

        if (Decision == FILEBELL_DECISION_ALLOW_ONCE ||
            Decision == FILEBELL_DECISION_ALLOW_ALWAYS) {
            slot->AllowOpMask |= (CacheOpMask & FILEBELL_OPMASK_ALL);
            slot->AllowExpireTicks = expire;
            slot->DenyOpMask &= ~(CacheOpMask & FILEBELL_OPMASK_ALL);
        } else {
            slot->DenyOpMask |= (CacheOpMask & FILEBELL_OPMASK_ALL);
            slot->DenyExpireTicks = expire;
            slot->AllowOpMask &= ~(CacheOpMask & FILEBELL_OPMASK_ALL);
        }
        slot->LastUsedTicks = now;
    }

    FltReleasePushLock(&gFastCacheLock);
}

VOID FileBellFastCacheFlush(VOID)
{
    if (!gFastCacheInitialized) {
        return;
    }
    FltAcquirePushLockExclusive(&gFastCacheLock);
    RtlZeroMemory(gFastCache, sizeof(gFastCache));
    FltReleasePushLock(&gFastCacheLock);
}

VOID FileBellFastCacheGetStats(_Out_ ULONG *OutActiveEntries,
                               _Out_ ULONG64 *OutHits)
{
    ULONG active = 0;
    ULONG i;
    ULONGLONG now;

    *OutActiveEntries = 0;
    *OutHits = (ULONG64)InterlockedCompareExchange64(&gFastCacheHits, 0, 0);

    if (!gFastCacheInitialized) {
        return;
    }

    now = KeQueryUnbiasedInterruptTime();
    FltAcquirePushLockShared(&gFastCacheLock);
    for (i = 0; i < FILEBELL_FAST_CACHE_SIZE; i++) {
        const FILEBELL_FAST_CACHE_ENTRY *e = &gFastCache[i];
        if (e->Valid && (now < e->AllowExpireTicks || now < e->DenyExpireTicks)) {
            active++;
        }
    }
    FltReleasePushLock(&gFastCacheLock);
    *OutActiveEntries = active;
}
