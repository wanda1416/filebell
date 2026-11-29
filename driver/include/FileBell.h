/*
 * FileBell 驱动内部共享声明（PROTECT-M2）。
 */

#pragma once

#include <fltKernel.h>

#include "Protocol.h"

#define FILEBELL_FILTER_NAME L"FileBell"
#define FILEBELL_INSTANCE_NAME L"FileBell Instance"
#define FILEBELL_POOL_TAG 'lleB'

/* 无服务连接时的兜底测试路径（卷内相对路径，M1 兼容） */
#define FILEBELL_FALLBACK_PROTECTED_PATH L"\\FileBellTest"

typedef enum _FILEBELL_POLICY {
    FILEBELL_POLICY_ALLOW = 0,
    FILEBELL_POLICY_DENY = 1,
    FILEBELL_POLICY_ASK = 2,
} FILEBELL_POLICY;

extern PFLT_FILTER gFileBellFilterHandle;

/* PathMatcher.c */
BOOLEAN FileBellPathIsUnderPrefix(_In_ PCUNICODE_STRING Path,
                                  _In_ PCUNICODE_STRING Prefix);

/* PolicyCache.c */
NTSTATUS FileBellPolicyInitialize(VOID);
VOID FileBellPolicyUninitialize(VOID);
NTSTATUS FileBellPolicyReplaceDirs(_In_ const FILEBELL_SYNC_DIRS_MSG *Msg);
FILEBELL_POLICY FileBellPolicyLookup(_In_ PFLT_FILE_NAME_INFORMATION NameInfo,
                                     _In_ ULONG CreateOptions);

/* Port.c */
NTSTATUS FileBellPortInitialize(_In_ PFLT_FILTER Filter);
VOID FileBellPortUninitialize(VOID);
VOID FileBellPortCleanup(VOID);
BOOLEAN FileBellPortIsClientProcess(_In_ HANDLE ProcessId);
FILEBELL_DECISION FileBellPortAskUserMode(_In_ HANDLE ProcessId,
                                          _In_ ULONG DesiredAccess,
                                          _In_ ULONG CreateDisposition,
                                          _In_ FILEBELL_ACCESS_KIND AccessKind,
                                          _In_ PCUNICODE_STRING FullNtPath);

/* PreCreate.c */
FLT_PREOP_CALLBACK_STATUS FileBellPreCreate(_Inout_ PFLT_CALLBACK_DATA Data,
                                            _In_ PCFLT_RELATED_OBJECTS FltObjects,
                                            _Outptr_ PVOID *CompletionContext);

FLT_PREOP_CALLBACK_STATUS FileBellPreSetInfo(_Inout_ PFLT_CALLBACK_DATA Data,
                                             _In_ PCFLT_RELATED_OBJECTS FltObjects,
                                             _Outptr_ PVOID *CompletionContext);

FLT_PREOP_CALLBACK_STATUS FileBellPreCleanup(_Inout_ PFLT_CALLBACK_DATA Data,
                                             _In_ PCFLT_RELATED_OBJECTS FltObjects,
                                             _Outptr_ PVOID *CompletionContext);

FLT_PREOP_CALLBACK_STATUS FileBellPreClose(_Inout_ PFLT_CALLBACK_DATA Data,
                                           _In_ PCFLT_RELATED_OBJECTS FltObjects,
                                           _Outptr_ PVOID *CompletionContext);
