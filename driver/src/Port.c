/*
 * Filter Manager 通信端口（\FileBellPort）。
 *
 * 职责：
 *   - 接受 filebell-service.exe 单连接（MaxConnections = 1，仅 SYSTEM/Admin 可连）；
 *   - 接收用户态下发的动态受保护目录表（FILEBELL_MSG_SYNC_DIRS）；
 *   - 将命中 PROTECT 目录的请求通过 FltSendMessage（带 30 秒超时）发送给服务决策；
 *   - 记录客户端 PID，防止服务进程自身 I/O 递归死锁。
 */

#include "FileBell.h"

static PFLT_PORT gServerPort = NULL;
static PFLT_PORT gClientPort = NULL;
static HANDLE gClientProcessId = NULL;
static EX_PUSH_LOCK gPortLock;
static LONG64 gNextRequestId = 0;
static BOOLEAN gPortInitialized = FALSE;

static NTSTATUS FileBellPortConnect(_In_ PFLT_PORT ClientPort,
                                    _In_opt_ PVOID ServerPortCookie,
                                    _In_reads_bytes_opt_(SizeOfContext) PVOID ConnectionContext,
                                    _In_ ULONG SizeOfContext,
                                    _Outptr_result_maybenull_ PVOID *ConnectionCookie)
{
    UNREFERENCED_PARAMETER(ServerPortCookie);
    UNREFERENCED_PARAMETER(ConnectionContext);
    UNREFERENCED_PARAMETER(SizeOfContext);

    *ConnectionCookie = NULL;

    FltAcquirePushLockExclusive(&gPortLock);
    if (gClientPort != NULL) {
        FltReleasePushLock(&gPortLock);
        return STATUS_CONNECTION_REFUSED;
    }
    gClientPort = ClientPort;
    gClientProcessId = PsGetCurrentProcessId();
    FltReleasePushLock(&gPortLock);

    DbgPrint("FileBell: service connected (pid=%lu)\n",
             (ULONG)(ULONG_PTR)gClientProcessId);
    return STATUS_SUCCESS;
}

static VOID FileBellPortDisconnect(_In_opt_ PVOID ConnectionCookie)
{
    PFLT_PORT portToClose = NULL;

    UNREFERENCED_PARAMETER(ConnectionCookie);

    FltAcquirePushLockExclusive(&gPortLock);
    portToClose = gClientPort;
    gClientPort = NULL;
    gClientProcessId = NULL;
    FltReleasePushLock(&gPortLock);

    if (portToClose != NULL && gFileBellFilterHandle != NULL) {
        FltCloseClientPort(gFileBellFilterHandle, &portToClose);
    }

    DbgPrint("FileBell: service disconnected\n");
}

static NTSTATUS FileBellPortMessage(_In_opt_ PVOID PortCookie,
                                    _In_reads_bytes_opt_(InputBufferLength) PVOID InputBuffer,
                                    _In_ ULONG InputBufferLength,
                                    _Out_writes_bytes_to_opt_(OutputBufferLength, *ReturnOutputBufferLength) PVOID OutputBuffer,
                                    _In_ ULONG OutputBufferLength,
                                    _Out_ PULONG ReturnOutputBufferLength)
{
    const FILEBELL_MESSAGE_HEADER *header;

    UNREFERENCED_PARAMETER(PortCookie);
    UNREFERENCED_PARAMETER(OutputBuffer);
    UNREFERENCED_PARAMETER(OutputBufferLength);

    *ReturnOutputBufferLength = 0;

    if (InputBuffer == NULL || InputBufferLength < sizeof(FILEBELL_MESSAGE_HEADER)) {
        return STATUS_INVALID_PARAMETER;
    }

    header = (const FILEBELL_MESSAGE_HEADER *)InputBuffer;
    if (header->Version != FILEBELL_PROTOCOL_VERSION ||
        header->Size != InputBufferLength) {
        return STATUS_INVALID_PARAMETER;
    }

    if (header->Type == FILEBELL_MSG_SYNC_DIRS) {
        if (InputBufferLength != sizeof(FILEBELL_SYNC_DIRS_MSG)) {
            return STATUS_INVALID_PARAMETER;
        }
        return FileBellPolicyReplaceDirs((const FILEBELL_SYNC_DIRS_MSG *)InputBuffer);
    }

    return STATUS_INVALID_DEVICE_REQUEST;
}

NTSTATUS FileBellPortInitialize(_In_ PFLT_FILTER Filter)
{
    NTSTATUS status;
    PSECURITY_DESCRIPTOR sd = NULL;
    OBJECT_ATTRIBUTES oa;
    UNICODE_STRING portName;

    FltInitializePushLock(&gPortLock);
    gPortInitialized = TRUE;

    status = FltBuildDefaultSecurityDescriptor(&sd, FLT_PORT_ALL_ACCESS);
    if (!NT_SUCCESS(status)) {
        FltDeletePushLock(&gPortLock);
        gPortInitialized = FALSE;
        return status;
    }

    RtlInitUnicodeString(&portName, FILEBELL_PORT_NAME);
    InitializeObjectAttributes(&oa,
                               &portName,
                               OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE,
                               NULL,
                               sd);

    status = FltCreateCommunicationPort(Filter,
                                        &gServerPort,
                                        &oa,
                                        NULL,
                                        FileBellPortConnect,
                                        FileBellPortDisconnect,
                                        FileBellPortMessage,
                                        1);

    FltFreeSecurityDescriptor(sd);

    if (!NT_SUCCESS(status)) {
        gServerPort = NULL;
        FltDeletePushLock(&gPortLock);
        gPortInitialized = FALSE;
        return status;
    }

    DbgPrint("FileBell: communication port \\FileBellPort ready\n");
    return STATUS_SUCCESS;
}

VOID FileBellPortUninitialize(VOID)
{
    if (!gPortInitialized) {
        return;
    }

    if (gServerPort != NULL) {
        FltCloseCommunicationPort(gServerPort);
        gServerPort = NULL;
    }

    FileBellPortDisconnect(NULL);
    // 注意：不在这里删除 gPortLock。FltUnregisterFilter 之前仍可能有在途
    // pre-create 回调查阅 gPortLock，删锁会 UAF；改由 FileBellPortCleanup 在
    // FltUnregisterFilter 返回后释放。
}

VOID FileBellPortCleanup(VOID)
{
    if (!gPortInitialized) {
        return;
    }

    FltDeletePushLock(&gPortLock);
    gPortInitialized = FALSE;
}

BOOLEAN FileBellPortIsClientProcess(_In_ HANDLE ProcessId)
{
    BOOLEAN isClient;

    if (!gPortInitialized || ProcessId == NULL) {
        return FALSE;
    }

    FltAcquirePushLockShared(&gPortLock);
    isClient = (gClientProcessId != NULL && gClientProcessId == ProcessId);
    FltReleasePushLock(&gPortLock);
    return isClient;
}

static VOID CopyUnicodeToFixedBuffer(_Out_writes_(DestChars) WCHAR *Dest,
                                     _In_ ULONG DestChars,
                                     _In_ PCUNICODE_STRING Src)
{
    ULONG copyChars;

    if (DestChars == 0) {
        return;
    }
    Dest[0] = L'\0';
    if (Src == NULL || Src->Buffer == NULL || Src->Length == 0) {
        return;
    }

    copyChars = Src->Length / sizeof(WCHAR);
    if (copyChars >= DestChars) {
        copyChars = DestChars - 1;
    }
    RtlCopyMemory(Dest, Src->Buffer, copyChars * sizeof(WCHAR));
    Dest[copyChars] = L'\0';
}

FILEBELL_DECISION FileBellPortAskUserMode(_In_ HANDLE ProcessId,
                                          _In_ ULONG DesiredAccess,
                                          _In_ ULONG CreateDisposition,
                                          _In_ FILEBELL_ACCESS_KIND AccessKind,
                                          _In_ PCUNICODE_STRING FullNtPath)
{
    PFLT_PORT clientPort = NULL;
    FILEBELL_ACCESS_REQUEST *req = NULL;
    FILEBELL_ACCESS_REPLY reply;
    ULONG replyLen = sizeof(reply);
    LARGE_INTEGER timeout;
    NTSTATUS status;
    FILEBELL_DECISION decision = FILEBELL_DECISION_DENY;

    if (!gPortInitialized || gFileBellFilterHandle == NULL) {
        return FILEBELL_DECISION_DENY;
    }

    /* 必须在 PASSIVE_LEVEL 才能安全调用 FltSendMessage */
    if (KeGetCurrentIrql() > PASSIVE_LEVEL) {
        return FILEBELL_DECISION_DENY;
    }

    FltAcquirePushLockShared(&gPortLock);
    clientPort = gClientPort;
    FltReleasePushLock(&gPortLock);

    if (clientPort == NULL) {
        /* PROTECT 目录在服务未连接时按 fail-closed 拒绝 */
        return FILEBELL_DECISION_DENY;
    }

    req = (FILEBELL_ACCESS_REQUEST *)ExAllocatePool2(
        POOL_FLAG_NON_PAGED,
        sizeof(FILEBELL_ACCESS_REQUEST),
        FILEBELL_POOL_TAG);
    if (req == NULL) {
        return FILEBELL_DECISION_DENY;
    }

    RtlZeroMemory(req, sizeof(*req));
    req->Header.Size = sizeof(FILEBELL_ACCESS_REQUEST);
    req->Header.Version = FILEBELL_PROTOCOL_VERSION;
    req->Header.Type = FILEBELL_MSG_ACCESS_REQUEST;
    req->RequestId = (FILEBELL_U64)InterlockedIncrement64(&gNextRequestId);
    req->ProcessId = (FILEBELL_U64)(ULONG_PTR)ProcessId;
    req->ParentProcessId = 0;
    req->SessionId = 0;
    req->DesiredAccess = DesiredAccess;
    req->CreateDisposition = CreateDisposition;
    req->AccessKind = (FILEBELL_U32)AccessKind;
    CopyUnicodeToFixedBuffer(req->FilePath, FILEBELL_MAX_FILE_PATH_CHARS, FullNtPath);

    RtlZeroMemory(&reply, sizeof(reply));
    /* 30 秒超时（相对时间，负值表示 100ns 单位） */
    timeout.QuadPart = -30LL * 10 * 1000 * 1000;

    status = FltSendMessage(gFileBellFilterHandle,
                            &clientPort,
                            req,
                            sizeof(*req),
                            &reply,
                            &replyLen,
                            &timeout);

    if (NT_SUCCESS(status) &&
        status != STATUS_TIMEOUT &&
        replyLen == sizeof(FILEBELL_ACCESS_REPLY) &&
        reply.Header.Version == FILEBELL_PROTOCOL_VERSION &&
        reply.Header.Type == FILEBELL_MSG_ACCESS_REPLY &&
        reply.Header.Size == sizeof(FILEBELL_ACCESS_REPLY) &&
        reply.RequestId == req->RequestId) {
        if (reply.Decision == FILEBELL_DECISION_ALLOW_ONCE ||
            reply.Decision == FILEBELL_DECISION_ALLOW_ALWAYS) {
            decision = (FILEBELL_DECISION)reply.Decision;
        }
    }

    ExFreePoolWithTag(req, FILEBELL_POOL_TAG);
    return decision;
}
