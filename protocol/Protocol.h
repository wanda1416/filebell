/*
 * Filebell 内核 <-> 用户态协议
 *
 * 该文件被驱动（内核 C）引用；Rust 服务端按相同布局实现结构体。
 * 任何字段变更都必须同步两侧，并递增 FILEBELL_PROTOCOL_VERSION。
 *
 * 约定：
 *   - 所有整数使用固定宽度类型；
 *   - 字符串统一为 UTF-16（内核 WCHAR / 用户态 wchar_t 在 Windows 下均为 2 字节）；
 *   - 结构体按默认 8 字节对齐，消息总长不超过 FILEBELL_MAX_MESSAGE_SIZE；
 *   - 未知版本、未知消息类型、长度不符一律丢弃，不得猜测。
 */

#pragma once

/* 内核侧不能包含用户态 <stdint.h>，会与 WDK 的 km\crt 冲突 */
#if defined(_KERNEL_MODE)
typedef UINT16 FILEBELL_U16;
typedef UINT32 FILEBELL_U32;
typedef UINT64 FILEBELL_U64;
typedef WCHAR FILEBELL_WCHAR;
#else
#include <stddef.h>
#include <stdint.h>
typedef uint16_t FILEBELL_U16;
typedef uint32_t FILEBELL_U32;
typedef uint64_t FILEBELL_U64;
typedef wchar_t FILEBELL_WCHAR;
#endif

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
    FILEBELL_U32 Size;      /* 整条消息字节数，含 Header */
    FILEBELL_U16 Version;   /* FILEBELL_PROTOCOL_VERSION */
    FILEBELL_U16 Type;      /* FILEBELL_MESSAGE_TYPE */
} FILEBELL_MESSAGE_HEADER;

typedef struct _FILEBELL_ACCESS_REQUEST {
    FILEBELL_MESSAGE_HEADER Header;

    FILEBELL_U64 RequestId;         /* 驱动分配，回复必须原样带回 */
    FILEBELL_U64 ProcessId;
    FILEBELL_U64 ParentProcessId;   /* 0 表示未知 */
    FILEBELL_U32 SessionId;
    FILEBELL_U32 DesiredAccess;     /* Create 的 DesiredAccess */
    FILEBELL_U32 CreateDisposition; /* Create 的 Disposition */
    FILEBELL_U32 IsDirectory;       /* 预留：目录打开不进入询问 */

    /* 以 NUL 结尾；截断时保证仍有终止符 */
    FILEBELL_WCHAR ProcessPath[FILEBELL_MAX_PROCESS_PATH_CHARS];
    FILEBELL_WCHAR FilePath[FILEBELL_MAX_FILE_PATH_CHARS];
} FILEBELL_ACCESS_REQUEST;

typedef struct _FILEBELL_ACCESS_REPLY {
    FILEBELL_MESSAGE_HEADER Header;

    FILEBELL_U64 RequestId;
    FILEBELL_U32 Decision;  /* FILEBELL_DECISION */
    FILEBELL_U32 Source;    /* FILEBELL_DECISION_SOURCE */
} FILEBELL_ACCESS_REPLY;

#pragma pack(pop)

/*
 * 期望大小（M2 接入 Rust 时在服务端用 size_of 断言）：
 *   FILEBELL_MESSAGE_HEADER  = 8
 *   FILEBELL_ACCESS_REPLY    = 24
 *   FILEBELL_ACCESS_REQUEST  = 3168
 */
