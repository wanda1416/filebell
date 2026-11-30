/*
 * FileBell 驱动内部共享声明（v3）。
 */

#pragma once

#include <fltKernel.h>

#include "Protocol.h"

#define FILEBELL_FILTER_NAME L"FileBell"
#define FILEBELL_INSTANCE_NAME L"FileBell Instance"
#define FILEBELL_POOL_TAG 'lleB'

typedef enum _FILEBELL_POLICY {
    FILEBELL_POLICY_ALLOW = 0,
    FILEBELL_POLICY_DENY = 1,
    FILEBELL_POLICY_ASK = 2,
} FILEBELL_POLICY;

typedef struct _FILEBELL_INSTANCE_CONTEXT {
    BOOLEAN IsNetworkVolume;
} FILEBELL_INSTANCE_CONTEXT, *PFILEBELL_INSTANCE_CONTEXT;

extern PFLT_FILTER gFileBellFilterHandle;

/* PathMatcher.c */
BOOLEAN FileBellPathIsUnderPrefix(_In_ PCUNICODE_STRING Path,
                                  _In_ PCUNICODE_STRING Prefix);
BOOLEAN FileBellPathEqualTrimmed(_In_ PCUNICODE_STRING A,
                                 _In_ PCUNICODE_STRING B);
BOOLEAN FileBellMatchPatternList(_In_ PCUNICODE_STRING FileName,
                                 _In_ PCUNICODE_STRING PatternList);

/* PolicyCache.c */
NTSTATUS FileBellPolicyInitialize(VOID);
VOID FileBellPolicyUninitialize(VOID);
NTSTATUS FileBellPolicyReplaceConfig(_In_reads_bytes_(BufLen) const UCHAR *Buf,
                                     _In_ ULONG BufLen);
BOOLEAN FileBellPolicyHasProtectRules(VOID);
ULONG FileBellPolicyGetFlags(VOID);
ULONG FileBellPolicyGetTimeoutMs(VOID);
ULONG FileBellPolicyGetRuleCount(VOID);
FILEBELL_POLICY FileBellPolicyLookup(_In_ PFLT_FILE_NAME_INFORMATION NameInfo,
                                     _In_ ULONG CreateOptions,
                                     _In_ ULONG OpMask,
                                     _Out_opt_ ULONG *OutDirId);

BOOLEAN FileBellFastCacheLookup(_In_ HANDLE ProcessId,
                                _In_ ULONG64 ProcessCreateTime,
                                _In_ ULONG DirId,
                                _In_ ULONG OpMask,
                                _Out_ FILEBELL_DECISION *OutDecision);
VOID FileBellFastCacheInsert(_In_ HANDLE ProcessId,
                             _In_ ULONG64 ProcessCreateTime,
                             _In_ ULONG DirId,
                             _In_ FILEBELL_DECISION Decision,
                             _In_ ULONG CacheOpMask,
                             _In_ ULONG CacheTtlMs);
VOID FileBellFastCacheFlush(VOID);
VOID FileBellFastCacheGetStats(_Out_ ULONG *OutActiveEntries,
                               _Out_ ULONG64 *OutHits);

/* Port.c */
NTSTATUS FileBellPortInitialize(_In_ PFLT_FILTER Filter);
VOID FileBellPortUninitialize(VOID);
VOID FileBellPortCleanup(VOID);
BOOLEAN FileBellPortIsClientProcess(_In_ HANDLE ProcessId);
FILEBELL_DECISION FileBellPortAskUserMode(_In_ PFLT_CALLBACK_DATA Data,
                                          _In_ HANDLE ProcessId,
                                          _In_ ULONG64 ProcessCreateTime,
                                          _In_ ULONG DirId,
                                          _In_ FILEBELL_OP_TYPE OpType,
                                          _In_ FILEBELL_ACCESS_KIND AccessKind,
                                          _In_ ULONG DesiredAccess,
                                          _In_ ULONG CreateDisposition,
                                          _In_ ULONG CreateOptions,
                                          _In_ ULONG SetInfoClass,
                                          _In_ PCUNICODE_STRING FilePath,
                                          _In_opt_ PCUNICODE_STRING DestPath);
VOID FileBellPortGetStats(_Out_ ULONG64 *OutIpcRequests,
                          _Out_ ULONG64 *OutIpcTimeouts);

/* PreCreate.c */
FLT_PREOP_CALLBACK_STATUS FileBellPreCreate(_Inout_ PFLT_CALLBACK_DATA Data,
                                            _In_ PCFLT_RELATED_OBJECTS FltObjects,
                                            _Outptr_ PVOID *CompletionContext);

FLT_PREOP_CALLBACK_STATUS FileBellPreSetInfo(_Inout_ PFLT_CALLBACK_DATA Data,
                                             _In_ PCFLT_RELATED_OBJECTS FltObjects,
                                             _Outptr_ PVOID *CompletionContext);
