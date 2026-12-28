#pragma once

static char* Ph_WToUtf8(const wchar_t* w, int wchars)
{
    if (!w || wchars <= 0) return NULL;

    int need = KERNEL32$WideCharToMultiByte(CP_UTF8, 0, w, wchars, NULL, 0, NULL, NULL);
    if (need <= 0) return NULL;

    char* out = (char*)intAlloc(need + 1);
    if (!out) return NULL;

    KERNEL32$WideCharToMultiByte(CP_UTF8, 0, w, wchars, out, need, NULL, NULL);
    out[need] = 0;
    return out;
}

static const char* Ph_EtypeName(LONG etype)
{
    switch (etype) {
        case PH_ETYPE_NULL:         return "none";
        case PH_ETYPE_DES_CBC_CRC:  return "des-cbc-crc";
        case PH_ETYPE_DES_CBC_MD4:  return "des-cbc-md4";
        case PH_ETYPE_DES_CBC_MD5:  return "des-cbc-md5";
        case PH_ETYPE_RC4_HMAC:     return "rc4-hmac";
        case PH_ETYPE_RC4_HMAC_EXP: return "rc4-hmac-exp";
        case PH_ETYPE_AES128_SHA1:  return "aes128-cts-hmac-sha1";
        case PH_ETYPE_AES256_SHA1:  return "aes256-cts-hmac-sha1";
        default:                    return "unknown";
    }
}

static void Ph_FormatFileTime(LARGE_INTEGER li, char* out, int cap)
{
    if (cap < 1) return;
    out[0] = 0;
    out[cap - 1] = 0;

    if (li.QuadPart == 0) {
        MSVCRT$_snprintf(out, cap - 1, "-");
        return;
    }

    FILETIME ft;
    ft.dwLowDateTime  = (DWORD)li.LowPart;
    ft.dwHighDateTime = (DWORD)li.HighPart;

    SYSTEMTIME st;
    intZeroMemory(&st, sizeof(st));
    if (!KERNEL32$FileTimeToSystemTime(&ft, &st)) {
        MSVCRT$_snprintf(out, cap - 1, "-");
        return;
    }

    MSVCRT$_snprintf(out, cap - 1,
        "%04u-%02u-%02u %02u:%02u:%02uZ",
        st.wYear, st.wMonth, st.wDay,
        st.wHour, st.wMinute, st.wSecond);
    out[cap - 1] = 0;
}

static BOOL Ph_CurrentLuid(LUID* pLuid)
{
    HANDLE hToken = NULL;

    if (!ADVAPI32$OpenThreadToken(KERNEL32$GetCurrentThread(), TOKEN_QUERY, TRUE, &hToken)) {
        if (KERNEL32$GetLastError() != ERROR_NO_TOKEN) return FALSE;
        if (!ADVAPI32$OpenProcessToken(KERNEL32$GetCurrentProcess(), TOKEN_QUERY, &hToken)) return FALSE;
    }

    TOKEN_STATISTICS stats;
    DWORD ret = 0;
    BOOL ok = ADVAPI32$GetTokenInformation(hToken, TokenStatistics, &stats, sizeof(stats), &ret);
    KERNEL32$CloseHandle(hToken);
    if (!ok) return FALSE;

    *pLuid = stats.AuthenticationId;
    return TRUE;
}

static BOOL Ph_HasTcb(void)
{
    HANDLE hToken = NULL;
    if (!ADVAPI32$OpenProcessToken(KERNEL32$GetCurrentProcess(), TOKEN_QUERY, &hToken)) return FALSE;

    LUID luid;
    intZeroMemory(&luid, sizeof(luid));
    if (!ADVAPI32$LookupPrivilegeValueA(NULL, SE_TCB_NAME, &luid)) {
        KERNEL32$CloseHandle(hToken);
        return FALSE;
    }

    PRIVILEGE_SET ps;
    intZeroMemory(&ps, sizeof(ps));
    ps.PrivilegeCount          = 1;
    ps.Privilege[0].Luid       = luid;
    ps.Privilege[0].Attributes = 0;

    BOOL has = FALSE;
    ADVAPI32$PrivilegeCheck(hToken, &ps, &has);
    KERNEL32$CloseHandle(hToken);
    return has == TRUE;
}

static void Ph_SanitizePath(char* s)
{
    for (; *s; s++) {
        unsigned char c = (unsigned char)*s;
        if (c < 0x20 || c == '/' || c == '\\' || c == ':' || c == '*' ||
            c == '?' || c == '"' || c == '<'  || c == '>' || c == '|')
            *s = '_';
    }
}

static void Ph_BuildKirbiName(const UNICODE_STRING* client,
                              const UNICODE_STRING* server,
                              LARGE_INTEGER endTime,
                              char* out, int cap)
{
    if (cap < 1) return;
    out[0] = 0;
    out[cap - 1] = 0;

    char* c = (client && client->Length)
              ? Ph_WToUtf8(client->Buffer, client->Length / (int)sizeof(wchar_t))
              : NULL;
    char* s = (server && server->Length)
              ? Ph_WToUtf8(server->Buffer, server->Length / (int)sizeof(wchar_t))
              : NULL;

    FILETIME ft;
    ft.dwLowDateTime  = (DWORD)endTime.LowPart;
    ft.dwHighDateTime = (DWORD)endTime.HighPart;

    SYSTEMTIME st;
    intZeroMemory(&st, sizeof(st));
    KERNEL32$FileTimeToSystemTime(&ft, &st);

    MSVCRT$_snprintf(out, cap - 1,
        "%s_%s_%04u%02u%02u-%02u%02u%02u.kirbi",
        c ? c : "unknown",
        s ? s : "unknown",
        st.wYear, st.wMonth, st.wDay,
        st.wHour, st.wMinute, st.wSecond);

    out[cap - 1] = 0;
    Ph_SanitizePath(out);

    if (c) intFree(c);
    if (s) intFree(s);
}
