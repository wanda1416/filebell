/*
 * FileBell 驱动内部共享声明。
 */

#pragma once

#include <fltKernel.h>

#include "Protocol.h"

#define FILEBELL_FILTER_NAME L"FileBell"
#define FILEBELL_INSTANCE_NAME L"FileBell Instance"

/* M1 阶段只支持少量硬编码路径，M3 由用户态下发动态规则 */
#define FILEBELL_MAX_PROTECTED_PATHS 8

/*
 * 卷内相对路径（FltParseFileNameInformation 之后 NameInfo->Path 的形态），
 * 例如 C:\FileBellTest\a.txt 的 Path 是 \FileBellTest\。
 */
#define FILEBELL_M1_PROTECTED_PATH L"\\FileBellTest"

typedef enum _FILEBELL_POLICY {
    FILEBELL_POLICY_ALLOW = 0,
    FILEBELL_POLICY_DENY = 1,
    FILEBELL_POLICY_ASK = 2, /* M2 起使用，M1 不会返回 */
} FILEBELL_POLICY;

extern PFLT_FILTER gFileBellFilterHandle;

/* PolicyCache.c */
NTSTATUS FileBellPolicyInitialize(VOID);
VOID FileBellPolicyUninitialize(VOID);
FILEBELL_POLICY FileBellPolicyLookup(_In_ PFLT_FILE_NAME_INFORMATION NameInfo,
                                     _In_ ULONG CreateOptions);

/* PathMatcher.c */
BOOLEAN FileBellPathIsUnderPrefix(_In_ PCUNICODE_STRING Path,
                                  _In_ PCUNICODE_STRING Prefix);

/* PreCreate.c */
FLT_PREOP_CALLBACK_STATUS FileBellPreCreate(_Inout_ PFLT_CALLBACK_DATA Data,
                                            _In_ PCFLT_RELATED_OBJECTS FltObjects,
                                            _Outptr_ PVOID *CompletionContext);

FLT_PREOP_CALLBACK_STATUS FileBellPreCleanup(_Inout_ PFLT_CALLBACK_DATA Data,
                                             _In_ PCFLT_RELATED_OBJECTS FltObjects,
                                             _Outptr_ PVOID *CompletionContext);

FLT_PREOP_CALLBACK_STATUS FileBellPreClose(_Inout_ PFLT_CALLBACK_DATA Data,
                                           _In_ PCFLT_RELATED_OBJECTS FltObjects,
                                           _Outptr_ PVOID *CompletionContext);
