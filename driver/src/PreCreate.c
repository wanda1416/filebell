/*
 * Create / SetInformation 回调（v3）。
 *
 * 产品边界（非杀软）：
 *   - 专注检查受保护目录中符合条件的实际文件内容读取、写入/截断、删除与重命名；
 *   - 不拦目录本身、不拦纯元数据查询、不做反恶意绕过对抗；
 *   - 无 PROTECT 规则或网络卷（可配置）时零路径查询开销直接放行；
 *   - 命中规则先查内核 Fast-Path 缓存，未命中再通过 \FileBellPort 询问用户态。
 */

#include "FileBell.h"

/*
 * 区分真正的内容读写/删除 与 纯元数据查询（如 FILE_READ_ATTRIBUTES / READ_CONTROL / SYNCHRONIZE）。
 * 返回 FALSE 表示纯元数据访问，内核直接放行。
 */
static BOOLEAN ClassifyCreateAccess(_In_ ULONG DesiredAccess,
                                    _In_ ULONG CreateOptions,
                                    _Out_ FILEBELL_ACCESS_KIND *OutKind,
                                    _Out_ ULONG *OutOpMask)
{
    ULONG disposition = (CreateOptions >> 24) & 0xFF;

    if (FlagOn(DesiredAccess, DELETE) ||
        FlagOn(CreateOptions, FILE_DELETE_ON_CLOSE)) {
        *OutKind = FILEBELL_ACCESS_DELETE;
        *OutOpMask = FILEBELL_OPMASK_DELETE;
        return TRUE;
    }

    if (FlagOn(DesiredAccess,
               FILE_WRITE_DATA | FILE_APPEND_DATA | FILE_WRITE_EA |
               WRITE_DAC | WRITE_OWNER | GENERIC_WRITE |
               MAXIMUM_ALLOWED | GENERIC_ALL) ||
        disposition == FILE_SUPERSEDE ||
        disposition == FILE_CREATE ||
        disposition == FILE_OVERWRITE ||
        disposition == FILE_OVERWRITE_IF) {
        *OutKind = FILEBELL_ACCESS_WRITE;
        *OutOpMask = FILEBELL_OPMASK_WRITE;
        return TRUE;
    }

    if (FlagOn(DesiredAccess,
               FILE_READ_DATA | FILE_EXECUTE | GENERIC_READ | GENERIC_EXECUTE)) {
        *OutKind = FILEBELL_ACCESS_READ;
        *OutOpMask = FILEBELL_OPMASK_READ;
        return TRUE;
    }

    *OutKind = FILEBELL_ACCESS_READ;
    *OutOpMask = 0;
    return FALSE;
}

static BOOLEAN ShouldSkipCommon(_In_ PFLT_CALLBACK_DATA Data,
                                _In_ PCFLT_RELATED_OBJECTS FltObjects,
                                _Out_ HANDLE *OutPid)
{
    PFILEBELL_INSTANCE_CONTEXT instCtx = NULL;
    HANDLE pid;

    *OutPid = NULL;

    if (!FileBellPolicyHasProtectRules()) {
        return TRUE;
    }

    if (!FLT_IS_IRP_OPERATION(Data) ||
        Data->RequestorMode == KernelMode ||
        FlagOn(Data->Iopb->IrpFlags, IRP_PAGING_IO | IRP_SYNCHRONOUS_PAGING_IO) ||
        IoGetTopLevelIrp() != NULL ||
        KeGetCurrentIrql() > PASSIVE_LEVEL) {
        return TRUE;
    }

    if (FltObjects->Instance != NULL &&
        (FileBellPolicyGetFlags() & FILEBELL_CFG_SKIP_NETWORK_VOLUMES) != 0) {
        if (NT_SUCCESS(FltGetInstanceContext(FltObjects->Instance, &instCtx)) && instCtx != NULL) {
            BOOLEAN isNet = instCtx->IsNetworkVolume;
            FltReleaseContext(instCtx);
            if (isNet) {
                return TRUE;
            }
        }
    }

    pid = (HANDLE)(ULONG_PTR)FltGetRequestorProcessId(Data);
    if (FileBellPortIsClientProcess(pid)) {
        return TRUE;
    }

    *OutPid = pid;
    return FALSE;
}

static ULONG64 GetRequestorCreateTime(_In_ PFLT_CALLBACK_DATA Data)
{
    PEPROCESS proc = FltGetRequestorProcess(Data);
    if (proc == NULL) {
        return 0;
    }
    return (ULONG64)PsGetProcessCreateTimeQuadPart(proc);
}

static NTSTATUS FileBellGetNameInfoSafe(_In_ PFLT_CALLBACK_DATA Data,
                                        _Outptr_ PFLT_FILE_NAME_INFORMATION *NameInfo)
{
    NTSTATUS status;

    *NameInfo = NULL;

    status = FltGetFileNameInformation(
        Data,
        FLT_FILE_NAME_NORMALIZED | FLT_FILE_NAME_QUERY_DEFAULT,
        NameInfo);

    if (!NT_SUCCESS(status)) {
        status = FltGetFileNameInformation(
            Data,
            FLT_FILE_NAME_OPENED | FLT_FILE_NAME_QUERY_DEFAULT,
            NameInfo);
    }

    return status;
}

FLT_PREOP_CALLBACK_STATUS FileBellPreCreate(_Inout_ PFLT_CALLBACK_DATA Data,
                                            _In_ PCFLT_RELATED_OBJECTS FltObjects,
                                            _Outptr_ PVOID *CompletionContext)
{
    NTSTATUS status;
    PFLT_FILE_NAME_INFORMATION nameInfo = NULL;
    FILEBELL_POLICY policy;
    HANDLE pid = NULL;
    ULONG createOptions;
    ULONG desiredAccess = 0;
    FILEBELL_ACCESS_KIND kind = FILEBELL_ACCESS_READ;
    ULONG opMask = 0;
    ULONG dirId = 0;
    ULONG disposition;
    ULONG64 createTime;
    FILEBELL_DECISION decision;

    UNREFERENCED_PARAMETER(CompletionContext);

    if (ShouldSkipCommon(Data, FltObjects, &pid)) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    /* 跳过页文件、目标目录与卷句柄打开（如 \\.\C:） */
    if (FlagOn(Data->Iopb->OperationFlags, SL_OPEN_PAGING_FILE | SL_OPEN_TARGET_DIRECTORY)) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }
    if (FltObjects->FileObject != NULL &&
        FlagOn(FltObjects->FileObject->Flags, FO_VOLUME_OPEN)) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    createOptions = Data->Iopb->Parameters.Create.Options;
    if (FlagOn(createOptions, FILE_DIRECTORY_FILE | FILE_OPEN_BY_FILE_ID)) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    if (Data->Iopb->Parameters.Create.SecurityContext != NULL) {
        desiredAccess = Data->Iopb->Parameters.Create.SecurityContext->DesiredAccess;
    }

    if (!ClassifyCreateAccess(desiredAccess, createOptions, &kind, &opMask)) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    status = FileBellGetNameInfoSafe(Data, &nameInfo);
    if (!NT_SUCCESS(status)) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    status = FltParseFileNameInformation(nameInfo);
    if (!NT_SUCCESS(status)) {
        FltReleaseFileNameInformation(nameInfo);
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    policy = FileBellPolicyLookup(nameInfo, createOptions, opMask, &dirId);
    if (policy == FILEBELL_POLICY_ALLOW) {
        FltReleaseFileNameInformation(nameInfo);
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    createTime = GetRequestorCreateTime(Data);
    if (FileBellFastCacheLookup(pid, createTime, dirId, opMask, &decision)) {
        FltReleaseFileNameInformation(nameInfo);
        if (decision == FILEBELL_DECISION_ALLOW_ONCE ||
            decision == FILEBELL_DECISION_ALLOW_ALWAYS) {
            return FLT_PREOP_SUCCESS_NO_CALLBACK;
        }
        Data->IoStatus.Status = STATUS_ACCESS_DENIED;
        Data->IoStatus.Information = 0;
        return FLT_PREOP_COMPLETE;
    }

    disposition = (createOptions >> 24) & 0xFF;
    decision = FileBellPortAskUserMode(
        Data,
        pid,
        createTime,
        dirId,
        FILEBELL_OP_CREATE,
        kind,
        desiredAccess,
        disposition,
        createOptions,
        0,
        &nameInfo->Name,
        NULL);

    FltReleaseFileNameInformation(nameInfo);

    if (decision == FILEBELL_DECISION_ALLOW_ONCE ||
        decision == FILEBELL_DECISION_ALLOW_ALWAYS) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    Data->IoStatus.Status = STATUS_ACCESS_DENIED;
    Data->IoStatus.Information = 0;
    return FLT_PREOP_COMPLETE;
}

FLT_PREOP_CALLBACK_STATUS FileBellPreSetInfo(_Inout_ PFLT_CALLBACK_DATA Data,
                                             _In_ PCFLT_RELATED_OBJECTS FltObjects,
                                             _Outptr_ PVOID *CompletionContext)
{
    FILE_INFORMATION_CLASS infoClass;
    ULONG infoLen;
    PVOID infoBuf;
    NTSTATUS status;
    BOOLEAN isDir = FALSE;
    HANDLE pid = NULL;
    FILEBELL_OP_TYPE opType = FILEBELL_OP_SET_DELETE;
    FILEBELL_ACCESS_KIND accessKind = FILEBELL_ACCESS_DELETE;
    ULONG opMask = FILEBELL_OPMASK_DELETE;
    PFLT_FILE_NAME_INFORMATION nameInfo = NULL;
    PFLT_FILE_NAME_INFORMATION destInfo = NULL;
    FILEBELL_POLICY policy = FILEBELL_POLICY_ALLOW;
    ULONG dirId = 0;
    ULONG64 createTime;
    FILEBELL_DECISION decision;
    PCUNICODE_STRING reportFilePath = NULL;
    PCUNICODE_STRING reportDestPath = NULL;

    UNREFERENCED_PARAMETER(CompletionContext);

    if (ShouldSkipCommon(Data, FltObjects, &pid)) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    infoClass = Data->Iopb->Parameters.SetFileInformation.FileInformationClass;
    infoLen = Data->Iopb->Parameters.SetFileInformation.Length;
    infoBuf = Data->Iopb->Parameters.SetFileInformation.InfoBuffer;

    switch (infoClass) {
    case FileDispositionInformation:
        if (infoBuf == NULL || infoLen < sizeof(FILE_DISPOSITION_INFORMATION) ||
            !((PFILE_DISPOSITION_INFORMATION)infoBuf)->DeleteFile) {
            return FLT_PREOP_SUCCESS_NO_CALLBACK;
        }
        opType = FILEBELL_OP_SET_DELETE;
        accessKind = FILEBELL_ACCESS_DELETE;
        opMask = FILEBELL_OPMASK_DELETE;
        break;

    case FileDispositionInformationEx:
        if (infoBuf == NULL || infoLen < sizeof(FILE_DISPOSITION_INFORMATION_EX) ||
            !FlagOn(((PFILE_DISPOSITION_INFORMATION_EX)infoBuf)->Flags, FILE_DISPOSITION_DELETE)) {
            return FLT_PREOP_SUCCESS_NO_CALLBACK;
        }
        opType = FILEBELL_OP_SET_DELETE;
        accessKind = FILEBELL_ACCESS_DELETE;
        opMask = FILEBELL_OPMASK_DELETE;
        break;

    case FileEndOfFileInformation:
    case FileAllocationInformation:
        if ((FileBellPolicyGetFlags() & FILEBELL_CFG_INTERCEPT_TRUNCATE) == 0) {
            return FLT_PREOP_SUCCESS_NO_CALLBACK;
        }
        opType = FILEBELL_OP_SET_TRUNCATE;
        accessKind = FILEBELL_ACCESS_TRUNCATE;
        opMask = FILEBELL_OPMASK_TRUNCATE;
        break;

    case FileRenameInformation:
    case FileRenameInformationEx:
        opType = FILEBELL_OP_RENAME;
        accessKind = FILEBELL_ACCESS_RENAME;
        opMask = FILEBELL_OPMASK_RENAME;
        break;

    default:
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    /* 只关注实际文件内容，目录自身的重命名/删除直接放行 */
    if (FltObjects->FileObject != NULL &&
        NT_SUCCESS(FltIsDirectory(FltObjects->FileObject, FltObjects->Instance, &isDir)) &&
        isDir) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    status = FileBellGetNameInfoSafe(Data, &nameInfo);
    if (!NT_SUCCESS(status)) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }
    if (!NT_SUCCESS(FltParseFileNameInformation(nameInfo))) {
        FltReleaseFileNameInformation(nameInfo);
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    policy = FileBellPolicyLookup(nameInfo, 0, opMask, &dirId);
    reportFilePath = &nameInfo->Name;

    if (opType == FILEBELL_OP_RENAME && infoBuf != NULL &&
        infoLen >= (ULONG)FIELD_OFFSET(FILE_RENAME_INFORMATION, FileName)) {
        PFILE_RENAME_INFORMATION renameInfo = (PFILE_RENAME_INFORMATION)infoBuf;
        if (renameInfo->FileNameLength > 0 &&
            renameInfo->FileNameLength <= infoLen - (ULONG)FIELD_OFFSET(FILE_RENAME_INFORMATION, FileName)) {
            NTSTATUS destStatus = FltGetDestinationFileNameInformation(
                FltObjects->Instance,
                FltObjects->FileObject,
                renameInfo->RootDirectory,
                renameInfo->FileName,
                renameInfo->FileNameLength,
                FLT_FILE_NAME_NORMALIZED | FLT_FILE_NAME_QUERY_DEFAULT,
                &destInfo);
            if (!NT_SUCCESS(destStatus)) {
                destStatus = FltGetDestinationFileNameInformation(
                    FltObjects->Instance,
                    FltObjects->FileObject,
                    renameInfo->RootDirectory,
                    renameInfo->FileName,
                    renameInfo->FileNameLength,
                    FLT_FILE_NAME_OPENED | FLT_FILE_NAME_QUERY_DEFAULT,
                    &destInfo);
            }
            if (NT_SUCCESS(destStatus) && destInfo != NULL) {
                if (NT_SUCCESS(FltParseFileNameInformation(destInfo))) {
                    reportDestPath = &destInfo->Name;
                    if (policy == FILEBELL_POLICY_ALLOW) {
                        ULONG destDirId = 0;
                        FILEBELL_POLICY destPolicy = FileBellPolicyLookup(destInfo, 0, opMask, &destDirId);
                        if (destPolicy != FILEBELL_POLICY_ALLOW) {
                            policy = destPolicy;
                            dirId = destDirId;
                        }
                    }
                }
            }
        }
    }

    if (policy == FILEBELL_POLICY_ALLOW) {
        if (destInfo != NULL) {
            FltReleaseFileNameInformation(destInfo);
        }
        FltReleaseFileNameInformation(nameInfo);
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    createTime = GetRequestorCreateTime(Data);
    if (FileBellFastCacheLookup(pid, createTime, dirId, opMask, &decision)) {
        if (destInfo != NULL) {
            FltReleaseFileNameInformation(destInfo);
        }
        FltReleaseFileNameInformation(nameInfo);
        if (decision == FILEBELL_DECISION_ALLOW_ONCE ||
            decision == FILEBELL_DECISION_ALLOW_ALWAYS) {
            return FLT_PREOP_SUCCESS_NO_CALLBACK;
        }
        Data->IoStatus.Status = STATUS_ACCESS_DENIED;
        Data->IoStatus.Information = 0;
        return FLT_PREOP_COMPLETE;
    }

    decision = FileBellPortAskUserMode(
        Data,
        pid,
        createTime,
        dirId,
        opType,
        accessKind,
        (opType == FILEBELL_OP_SET_TRUNCATE) ? FILE_WRITE_DATA : DELETE,
        0,
        0,
        (ULONG)infoClass,
        reportFilePath,
        reportDestPath);

    if (destInfo != NULL) {
        FltReleaseFileNameInformation(destInfo);
    }
    FltReleaseFileNameInformation(nameInfo);

    if (decision == FILEBELL_DECISION_ALLOW_ONCE ||
        decision == FILEBELL_DECISION_ALLOW_ALWAYS) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    Data->IoStatus.Status = STATUS_ACCESS_DENIED;
    Data->IoStatus.Information = 0;
    return FLT_PREOP_COMPLETE;
}
