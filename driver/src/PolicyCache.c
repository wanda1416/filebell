/*
 * 受保护目录策略缓存（读写锁保护，支持用户态通过 \FileBellPort 动态同步）。
 *
 * - 支持按完整 NT 设备路径匹配（如 \Device\HarddiskVolume3\FileBellTest），
 *   也兼容无卷前缀的相对路径（如 \FileBellTest）。
 * - 服务未同步前默认为空安全放行（或可通过同步表下发规则），避免误伤系统。
 */

#include "FileBell.h"

typedef struct _FILEBELL_DIR_RULE {
    FILEBELL_U32 Mode;
    BOOLEAN IsFullNtPath;
    UNICODE_STRING Prefix;
    WCHAR Storage[FILEBELL_MAX_DIR_PREFIX_CHARS];
} FILEBELL_DIR_RULE;

static EX_PUSH_LOCK gPolicyLock;
static FILEBELL_DIR_RULE gDirRules[FILEBELL_MAX_SYNC_DIRS];
static ULONG gDirRuleCount = 0;
static BOOLEAN gPolicyInitialized = FALSE;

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
    RtlZeroMemory(gDirRules, sizeof(gDirRules));
    gDirRuleCount = 0;
    gPolicyInitialized = TRUE;
    return STATUS_SUCCESS;
}

VOID FileBellPolicyUninitialize(VOID)
{
    if (!gPolicyInitialized) {
        return;
    }

    FltAcquirePushLockExclusive(&gPolicyLock);
    RtlZeroMemory(gDirRules, sizeof(gDirRules));
    gDirRuleCount = 0;
    gPolicyInitialized = FALSE;
    FltReleasePushLock(&gPolicyLock);

    FltDeletePushLock(&gPolicyLock);
}

NTSTATUS FileBellPolicyReplaceDirs(_In_ const FILEBELL_SYNC_DIRS_MSG *Msg)
{
    ULONG count;
    ULONG i;
    ULONG accepted = 0;

    if (!gPolicyInitialized || Msg == NULL) {
        return STATUS_INVALID_PARAMETER;
    }

    count = Msg->Count;
    if (count > FILEBELL_MAX_SYNC_DIRS) {
        return STATUS_INVALID_PARAMETER;
    }

    FltAcquirePushLockExclusive(&gPolicyLock);

    RtlZeroMemory(gDirRules, sizeof(gDirRules));

    for (i = 0; i < count; i++) {
        SIZE_T len = 0;
        const WCHAR *src = Msg->Entries[i].Prefix;

        while (len < (FILEBELL_MAX_DIR_PREFIX_CHARS - 1) && src[len] != L'\0') {
            len++;
        }
        if (len == 0) {
            continue;
        }

        RtlCopyMemory(gDirRules[accepted].Storage, src, len * sizeof(WCHAR));
        gDirRules[accepted].Storage[len] = L'\0';
        gDirRules[accepted].Prefix.Buffer = gDirRules[accepted].Storage;
        gDirRules[accepted].Prefix.Length = (USHORT)(len * sizeof(WCHAR));
        gDirRules[accepted].Prefix.MaximumLength =
            (USHORT)(FILEBELL_MAX_DIR_PREFIX_CHARS * sizeof(WCHAR));
        gDirRules[accepted].Mode = Msg->Entries[i].Mode;
        gDirRules[accepted].IsFullNtPath = IsDevicePrefix(&gDirRules[accepted].Prefix);
        accepted++;
    }

    gDirRuleCount = accepted;
    FltReleasePushLock(&gPolicyLock);

    DbgPrint("FileBell: synced %lu protected dir(s) from user-mode service\n", accepted);
    return STATUS_SUCCESS;
}

FILEBELL_POLICY FileBellPolicyLookup(_In_ PFLT_FILE_NAME_INFORMATION NameInfo,
                                     _In_ ULONG CreateOptions)
{
    ULONG i;
    FILEBELL_POLICY result = FILEBELL_POLICY_ALLOW;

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
        BOOLEAN matched;
        if (gDirRules[i].IsFullNtPath) {
            matched = FileBellPathIsUnderPrefix(&NameInfo->Name, &gDirRules[i].Prefix);
        } else {
            /* 卷内相对路径：用 ParentDir 拼接判断（与 M1 一致） */
            matched = FileBellPathIsUnderPrefix(&NameInfo->ParentDir, &gDirRules[i].Prefix) ||
                      RtlEqualUnicodeString(&NameInfo->ParentDir, &gDirRules[i].Prefix, TRUE);
        }

        if (matched) {
            if (gDirRules[i].Mode == FILEBELL_DIR_MODE_PROTECT) {
                result = FILEBELL_POLICY_ASK;
            } else {
                /* OBSERVE 模式目录不走内核拦截 */
                result = FILEBELL_POLICY_ALLOW;
            }
            break;
        }
    }

    FltReleasePushLock(&gPolicyLock);
    return result;
}
