/*
 * Create / SetInformation / Cleanup / Close 回调（PROTECT-M2）。
 *
 * 关键安全边界：
 *   1. 跳过内核态请求、分页 I/O、TopLevelIrp != NULL、卷打开、页文件、目录本身；
 *   2. 跳过 filebell-service.exe 自身 I/O，彻底防止端口通信递归死锁；
 *   3. 名称查询先查 NORMALIZED，失败降级 OPENED；常规路径不存在探测不误杀为 ACCESS_DENIED；
 *   4. 精确区分 Read / Write / Delete，并在 SetInformation 拦截删除与重命名。
 */

#include "FileBell.h"

/*
 * 区分真正的内容读写/删除 与 纯元数据查询（如 FILE_READ_ATTRIBUTES / READ_CONTROL / SYNCHRONIZE）。
 * 返回 FALSE 表示纯元数据访问，内核直接放行，不触发用户态审批与审计刷屏。
 */
static BOOLEAN ClassifyCreateAccess(_In_ ULONG DesiredAccess,
                                    _In_ ULONG CreateOptions,
                                    _Out_ FILEBELL_ACCESS_KIND *OutKind)
{
    ULONG disposition = (CreateOptions >> 24) & 0xFF;

    if (FlagOn(DesiredAccess, DELETE) ||
        FlagOn(CreateOptions, FILE_DELETE_ON_CLOSE)) {
        *OutKind = FILEBELL_ACCESS_DELETE;
        return TRUE;
    }

    // MAXIMUM_ALLOWED / GENERIC_ALL 可能隐含写权限，归为 WRITE 走更严格的策略。
    if (FlagOn(DesiredAccess,
               FILE_WRITE_DATA | FILE_APPEND_DATA | FILE_WRITE_EA |
               WRITE_DAC | WRITE_OWNER | GENERIC_WRITE |
               MAXIMUM_ALLOWED | GENERIC_ALL) ||
        disposition == FILE_SUPERSEDE ||
        disposition == FILE_CREATE ||
        disposition == FILE_OVERWRITE ||
        disposition == FILE_OVERWRITE_IF) {
        *OutKind = FILEBELL_ACCESS_WRITE;
        return TRUE;
    }

    if (FlagOn(DesiredAccess,
               FILE_READ_DATA | FILE_EXECUTE | GENERIC_READ | GENERIC_EXECUTE)) {
        *OutKind = FILEBELL_ACCESS_READ;
        return TRUE;
    }

    /* 仅请求 FILE_READ_ATTRIBUTES / READ_CONTROL / SYNCHRONIZE / FILE_READ_EA 等元数据，不读不写内容 */
    *OutKind = FILEBELL_ACCESS_READ;
    return FALSE;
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
    HANDLE pid;
    ULONG createOptions;
    ULONG desiredAccess = 0;

    UNREFERENCED_PARAMETER(CompletionContext);

    /* 仅处理基于 IRP 的用户态非分页请求 */
    if (!FLT_IS_IRP_OPERATION(Data) ||
        Data->RequestorMode == KernelMode ||
        FlagOn(Data->Iopb->IrpFlags, IRP_PAGING_IO | IRP_SYNCHRONOUS_PAGING_IO) ||
        IoGetTopLevelIrp() != NULL) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    /* 跳过页文件、重命名目标目录与卷句柄打开（如 \\.\C:） */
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

    /* 跳过服务进程自身 I/O，防止递归死锁 */
    pid = PsGetCurrentProcessId();
    if (FileBellPortIsClientProcess(pid)) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    status = FileBellGetNameInfoSafe(Data, &nameInfo);
    if (!NT_SUCCESS(status)) {
        /* 常规名称解析失败交回文件系统返回原错误，避免误杀系统探测 */
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    status = FltParseFileNameInformation(nameInfo);
    if (!NT_SUCCESS(status)) {
        FltReleaseFileNameInformation(nameInfo);
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    policy = FileBellPolicyLookup(nameInfo, createOptions);
    if (policy == FILEBELL_POLICY_ALLOW) {
        FltReleaseFileNameInformation(nameInfo);
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    if (Data->Iopb->Parameters.Create.SecurityContext != NULL) {
        desiredAccess = Data->Iopb->Parameters.Create.SecurityContext->DesiredAccess;
    }

    if (policy == FILEBELL_POLICY_ASK) {
        FILEBELL_ACCESS_KIND kind = FILEBELL_ACCESS_READ;
        ULONG disposition = (createOptions >> 24) & 0xFF;
        FILEBELL_DECISION decision;

        if (!ClassifyCreateAccess(desiredAccess, createOptions, &kind)) {
            FltReleaseFileNameInformation(nameInfo);
            return FLT_PREOP_SUCCESS_NO_CALLBACK;
        }

        decision = FileBellPortAskUserMode(
            pid,
            desiredAccess,
            disposition,
            kind,
            &nameInfo->Name);

        FltReleaseFileNameInformation(nameInfo);

        if (decision == FILEBELL_DECISION_ALLOW_ONCE ||
            decision == FILEBELL_DECISION_ALLOW_ALWAYS) {
            return FLT_PREOP_SUCCESS_NO_CALLBACK;
        }

        Data->IoStatus.Status = STATUS_ACCESS_DENIED;
        Data->IoStatus.Information = 0;
        return FLT_PREOP_COMPLETE;
    }

    FltReleaseFileNameInformation(nameInfo);
    Data->IoStatus.Status = STATUS_ACCESS_DENIED;
    Data->IoStatus.Information = 0;
    return FLT_PREOP_COMPLETE;
}

FLT_PREOP_CALLBACK_STATUS FileBellPreSetInfo(_Inout_ PFLT_CALLBACK_DATA Data,
                                             _In_ PCFLT_RELATED_OBJECTS FltObjects,
                                             _Outptr_ PVOID *CompletionContext)
{
    FILE_INFORMATION_CLASS infoClass;
    NTSTATUS status;
    PFLT_FILE_NAME_INFORMATION nameInfo = NULL;
    FILEBELL_POLICY policy;
    HANDLE pid;
    FILEBELL_DECISION decision;

    UNREFERENCED_PARAMETER(FltObjects);
    UNREFERENCED_PARAMETER(CompletionContext);

    if (!FLT_IS_IRP_OPERATION(Data) ||
        Data->RequestorMode == KernelMode ||
        FlagOn(Data->Iopb->IrpFlags, IRP_PAGING_IO | IRP_SYNCHRONOUS_PAGING_IO) ||
        IoGetTopLevelIrp() != NULL) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    infoClass = Data->Iopb->Parameters.SetFileInformation.FileInformationClass;
    if (infoClass != FileDispositionInformation &&
        infoClass != FileDispositionInformationEx &&
        infoClass != FileRenameInformation &&
        infoClass != FileRenameInformationEx) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    pid = PsGetCurrentProcessId();
    if (FileBellPortIsClientProcess(pid)) {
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

    policy = FileBellPolicyLookup(nameInfo, 0);
    if (policy == FILEBELL_POLICY_ALLOW &&
        (infoClass == FileRenameInformation || infoClass == FileRenameInformationEx)) {
        /* 重命名目标路径防绕过：禁止把外部文件改名迁入受保护目录或覆盖受保护文件 */
        ULONG infoLen = Data->Iopb->Parameters.SetFileInformation.Length;
        PFILE_RENAME_INFORMATION renameInfo =
            (PFILE_RENAME_INFORMATION)Data->Iopb->Parameters.SetFileInformation.InfoBuffer;
        if (renameInfo != NULL &&
            infoLen >= (ULONG)FIELD_OFFSET(FILE_RENAME_INFORMATION, FileName) &&
            renameInfo->FileNameLength > 0 &&
            renameInfo->FileNameLength <= infoLen - (ULONG)FIELD_OFFSET(FILE_RENAME_INFORMATION, FileName)) {
            PFLT_FILE_NAME_INFORMATION destInfo = NULL;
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
                    FILEBELL_POLICY destPolicy = FileBellPolicyLookup(destInfo, 0);
                    if (destPolicy != FILEBELL_POLICY_ALLOW) {
                        FltReleaseFileNameInformation(nameInfo);
                        nameInfo = destInfo;
                        destInfo = NULL;
                        policy = destPolicy;
                    }
                }
                if (destInfo != NULL) {
                    FltReleaseFileNameInformation(destInfo);
                }
            }
        }
    }

    if (policy == FILEBELL_POLICY_ALLOW) {
        FltReleaseFileNameInformation(nameInfo);
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    decision = FileBellPortAskUserMode(
        pid,
        DELETE,
        0,
        FILEBELL_ACCESS_DELETE,
        &nameInfo->Name);
    FltReleaseFileNameInformation(nameInfo);

    if (decision == FILEBELL_DECISION_ALLOW_ONCE ||
        decision == FILEBELL_DECISION_ALLOW_ALWAYS) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    Data->IoStatus.Status = STATUS_ACCESS_DENIED;
    Data->IoStatus.Information = 0;
    return FLT_PREOP_COMPLETE;
}

FLT_PREOP_CALLBACK_STATUS FileBellPreCleanup(_Inout_ PFLT_CALLBACK_DATA Data,
                                             _In_ PCFLT_RELATED_OBJECTS FltObjects,
                                             _Outptr_ PVOID *CompletionContext)
{
    UNREFERENCED_PARAMETER(Data);
    UNREFERENCED_PARAMETER(FltObjects);
    UNREFERENCED_PARAMETER(CompletionContext);
    return FLT_PREOP_SUCCESS_NO_CALLBACK;
}

FLT_PREOP_CALLBACK_STATUS FileBellPreClose(_Inout_ PFLT_CALLBACK_DATA Data,
                                           _In_ PCFLT_RELATED_OBJECTS FltObjects,
                                           _Outptr_ PVOID *CompletionContext)
{
    UNREFERENCED_PARAMETER(Data);
    UNREFERENCED_PARAMETER(FltObjects);
    UNREFERENCED_PARAMETER(CompletionContext);
    return FLT_PREOP_SUCCESS_NO_CALLBACK;
}
