/*
 * Filebell 内核 <-> 用户态协议
 *
 * 该文件同时被驱动（C）和 Rust 服务端引用，任何字段变更都必须同步两侧，
 * 并递增 FILEBELL_PROTOCOL_VERSION。
 *
 * 约定：
 *   - 所有整数使用固定宽度类型；
 *   - 字符串统一为 UTF-16（wchar_t 在 MSVC 下为 2 字节）；
 *   - 结构体按默认 8 字节对齐，消息总长不超过 FILEBELL_MAX_MESSAGE_SIZE；
 *   - 未知版本、未知消息类型、长度不符一律丢弃，不得猜测。
 */

#pragma once

#include <stddef.h>
#include <stdint.h>

#define FILEBELL_PROTOCOL_VERSION 1

/* Filter Manager 通信端口名称（用户态前缀为 \\.\） */
#define FILEBELL_PORT_NAME L"\\FileBellPort"

/* 单条消息上限，需与驱动侧端口回调缓冲区一致 */
#define FILEBELL_MAX_MESSAGE_SIZE 4096

/* 路径缓冲：Windows 最大路径约 32767 字符，MVP 只支持常规路径 */
#define FILEBELL_MAX_PROCESS_PATH_CHARS 520
#define FILEBELL_MAX_FILE_PATH_CHARS 1040

typedef enum _FILEBELL_MESSAGE_TYPE {
    FILEBELL_MSG_ACCESS_REQUEST = 1,
    FILEBELL_MSG_ACCESS_REPLY = 2,
} FILEBELL_MESSAGE_TYPE;

typedef enum _FILEBELL_DECISION {
    FILEBELL_DECISION_ALLOW_ONCE = 1,
    FILEBELL_DECISION_ALLOW_ALWAYS = 2,
    FILEBELL_DECISION_DENY = 3,
    FILEBELL_DECISION_DENY_ALWAYS = 4,
} FILEBELL_DECISION;

/* 决定来源，用于日志与排查，不参与授权判断 */
typedef enum _FILEBELL_DECISION_SOURCE {
    FILEBELL_SOURCE_USER = 1,
    FILEBELL_SOURCE_RULE_ALLOW = 2,
    FILEBELL_SOURCE_RULE_DENY = 3,
    FILEBELL_SOURCE_IGNORE = 4,
    FILEBELL_SOURCE_TIMEOUT = 5,
    FILEBELL_SOURCE_ERROR = 6,
} FILEBELL_DECISION_SOURCE;

#pragma pack(push, 8)

typedef struct _FILEBELL_MESSAGE_HEADER {
    uint32_t Size;      /* 整条消息字节数，含 Header */
    uint16_t Version;   /* FILEBELL_PROTOCOL_VERSION */
    uint16_t Type;      /* FILEBELL_MESSAGE_TYPE */
} FILEBELL_MESSAGE_HEADER;

typedef struct _FILEBELL_ACCESS_REQUEST {
    FILEBELL_MESSAGE_HEADER Header;

    uint64_t RequestId;         /* 驱动分配，回复必须原样带回 */
    uint64_t ProcessId;
    uint64_t ParentProcessId;   /* 0 表示未知 */
    uint32_t SessionId;
    uint32_t DesiredAccess;     /* Create 的 DesiredAccess */
    uint32_t CreateDisposition; /* Create 的 Disposition */
    uint32_t IsDirectory;       /* 预留：目录打开不应进入询问 */

    /* 以 NUL 结尾；截断时保证仍有终止符 */
    wchar_t ProcessPath[FILEBELL_MAX_PROCESS_PATH_CHARS];
    wchar_t FilePath[FILEBELL_MAX_FILE_PATH_CHARS];
} FILEBELL_ACCESS_REQUEST;

typedef struct _FILEBELL_ACCESS_REPLY {
    FILEBELL_MESSAGE_HEADER Header;

    uint64_t RequestId;
    uint32_t Decision;  /* FILEBELL_DECISION */
    uint32_t Source;    /* FILEBELL_DECISION_SOURCE */
} FILEBELL_ACCESS_REPLY;

#pragma pack(pop)

#if defined(__cplusplus)
#define FILEBELL_STATIC_ASSERT(cond, msg) static_assert(cond, msg)
#elif defined(_MSC_VER)
#define FILEBELL_STATIC_ASSERT(cond, msg) _Static_assert(cond, msg)
#else
#define FILEBELL_STATIC_ASSERT(cond, msg) _Static_assert(cond, msg)
#endif

/* 编译期校验，防止两端结构漂移 */
FILEBELL_STATIC_ASSERT(sizeof(FILEBELL_MESSAGE_HEADER) == 8, "FILEBELL_MESSAGE_HEADER size");
FILEBELL_STATIC_ASSERT(sizeof(FILEBELL_ACCESS_REPLY) == 24, "FILEBELL_ACCESS_REPLY size");
FILEBELL_STATIC_ASSERT(sizeof(FILEBELL_ACCESS_REQUEST) <= FILEBELL_MAX_MESSAGE_SIZE,
                       "FILEBELL_ACCESS_REQUEST exceeds message limit");
