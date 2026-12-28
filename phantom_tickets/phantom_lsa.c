#pragma once

static NTSTATUS Ph_ConnectLsa(HANDLE* phLsa, BOOL* pTrusted)
{
    *phLsa    = NULL;
    *pTrusted = FALSE;

    if (Ph_HasTcb()) {
        static CHAR procName[] = "LsaPh";

        LSA_STRING pname;
        pname.Buffer        = procName;
        pname.Length        = (USHORT)(sizeof(procName) - 1);
        pname.MaximumLength = (USHORT)sizeof(procName);

        LSA_OPERATIONAL_MODE mode = 0;
        NTSTATUS st = SECUR32$LsaRegisterLogonProcess(&pname, phLsa, &mode);
        if (NT_SUCCESS(st)) {
            *pTrusted = TRUE;
            return st;
        }
    }

    return SECUR32$LsaConnectUntrusted(phLsa);
}

static void Ph_DisconnectLsa(HANDLE hLsa)
{
    if (hLsa) SECUR32$LsaDeregisterLogonProcess(hLsa);
}

static NTSTATUS Ph_LookupKerberos(HANDLE hLsa, PULONG pPkgId)
{
    static CHAR kerb[] = "Kerberos";

    LSA_STRING name;
    name.Buffer        = kerb;
    name.Length        = (USHORT)(sizeof(kerb) - 1);
    name.MaximumLength = (USHORT)sizeof(kerb);

    return SECUR32$LsaLookupAuthenticationPackage(hLsa, &name, pPkgId);
}
