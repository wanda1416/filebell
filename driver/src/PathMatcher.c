/*
 * 路径匹配。
 *
 * 只做目录边界匹配，不做子串匹配，且忽略目录本身（无论是否带尾部反斜杠）：
 *   \Device\HarddiskVolume3\FileBellTest           不保护（目录本身）
 *   \Device\HarddiskVolume3\FileBellTest\          不保护（目录本身）
 *   \Device\HarddiskVolume3\FileBellTest\a.txt     保护
 *   \Device\HarddiskVolume3\FileBellTest2\a.txt    不保护
 */

#include "FileBell.h"

BOOLEAN FileBellPathIsUnderPrefix(_In_ PCUNICODE_STRING Path,
                                  _In_ PCUNICODE_STRING Prefix)
{
    UNICODE_STRING trimmedPath;
    UNICODE_STRING trimmedPrefix;

    if (Path == NULL || Prefix == NULL ||
        Path->Buffer == NULL || Prefix->Buffer == NULL ||
        Prefix->Length == 0) {
        return FALSE;
    }

    trimmedPath = *Path;
    while (trimmedPath.Length > sizeof(WCHAR) &&
           trimmedPath.Buffer[(trimmedPath.Length / sizeof(WCHAR)) - 1] == L'\\') {
        trimmedPath.Length -= sizeof(WCHAR);
    }

    trimmedPrefix = *Prefix;
    while (trimmedPrefix.Length > sizeof(WCHAR) &&
           trimmedPrefix.Buffer[(trimmedPrefix.Length / sizeof(WCHAR)) - 1] == L'\\') {
        trimmedPrefix.Length -= sizeof(WCHAR);
    }

    if (trimmedPath.Length <= trimmedPrefix.Length) {
        return FALSE;
    }

    if (!RtlPrefixUnicodeString(&trimmedPrefix, &trimmedPath, TRUE)) {
        return FALSE;
    }

    /* 前缀后必须紧跟路径分隔符，避免 \FileBellTest 命中 \FileBellTest2 */
    if (trimmedPath.Buffer[trimmedPrefix.Length / sizeof(WCHAR)] != L'\\') {
        return FALSE;
    }

    /* 分隔符之后必须还有文件名字符 */
    return trimmedPath.Length > trimmedPrefix.Length + sizeof(WCHAR);
}
