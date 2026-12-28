#pragma once

#define KERB_RETRIEVE_TICKET_DEFAULT        0x0
#define KERB_RETRIEVE_TICKET_DONT_USE_CACHE 0x1
#define KERB_RETRIEVE_TICKET_USE_CACHE_ONLY 0x2
#define KERB_RETRIEVE_TICKET_USE_CREDHANDLE 0x4
#define KERB_RETRIEVE_TICKET_AS_KERB_CRED   0x8
#define KERB_RETRIEVE_TICKET_WITH_SEC_CRED  0x10
#define KERB_RETRIEVE_TICKET_CACHE_TICKET   0x20
#define KERB_RETRIEVE_TICKET_MAX_LIFETIME   0x40

#define PH_ETYPE_NULL         0
#define PH_ETYPE_DES_CBC_CRC  1
#define PH_ETYPE_DES_CBC_MD4  2
#define PH_ETYPE_DES_CBC_MD5  3
#define PH_ETYPE_RC4_HMAC     0x17
#define PH_ETYPE_RC4_HMAC_EXP 0x18
#define PH_ETYPE_AES128_SHA1  0x11
#define PH_ETYPE_AES256_SHA1  0x12

#ifndef NT_SUCCESS
#define NT_SUCCESS(S) (((NTSTATUS)(S)) >= 0)
#endif

#ifndef STATUS_NO_MEMORY
#define STATUS_NO_MEMORY ((NTSTATUS)0xC0000017L)
#endif

#ifndef SE_TCB_NAME
#define SE_TCB_NAME "SeTcbPrivilege"
#endif

typedef enum _PH_KERB_MSG {
    PhKerbQueryTicketCache      = 1,
    PhKerbRetrieveTicket        = 4,
    PhKerbPurgeTicketCache      = 6,
    PhKerbRetrieveEncodedTicket = 8,
    PhKerbQueryTicketCacheEx2   = 20
} PH_KERB_MSG;

typedef struct _PH_RETRIEVE_REQ {
    ULONG          MessageType;
    LUID           LogonId;
    UNICODE_STRING TargetName;
    ULONG          TicketFlags;
    ULONG          CacheOptions;
    LONG           EncryptionType;
    SecHandle      CredentialsHandle;
} PH_RETRIEVE_REQ, *PPH_RETRIEVE_REQ;

typedef struct _PH_EXTERNAL_NAME {
    USHORT         NameType;
    USHORT         NameCount;
    UNICODE_STRING Names[1];
} PH_EXTERNAL_NAME, *PPH_EXTERNAL_NAME;

typedef struct _PH_CRYPTO_KEY {
    LONG   KeyType;
    ULONG  Length;
    PUCHAR Value;
} PH_CRYPTO_KEY, *PPH_CRYPTO_KEY;

typedef struct _PH_EXTERNAL_TICKET {
    PPH_EXTERNAL_NAME ServiceName;
    PPH_EXTERNAL_NAME TargetName;
    PPH_EXTERNAL_NAME ClientName;
    UNICODE_STRING    DomainName;
    UNICODE_STRING    TargetDomainName;
    UNICODE_STRING    AltTargetDomainName;
    PH_CRYPTO_KEY     SessionKey;
    ULONG             TicketFlags;
    ULONG             Flags;
    LARGE_INTEGER     KeyExpirationTime;
    LARGE_INTEGER     StartTime;
    LARGE_INTEGER     EndTime;
    LARGE_INTEGER     RenewUntil;
    LARGE_INTEGER     TimeSkew;
    ULONG             EncodedTicketSize;
    PUCHAR            EncodedTicket;
} PH_EXTERNAL_TICKET, *PPH_EXTERNAL_TICKET;

typedef struct _PH_RETRIEVE_RESP {
    PH_EXTERNAL_TICKET Ticket;
} PH_RETRIEVE_RESP, *PPH_RETRIEVE_RESP;

typedef struct _PH_CACHE_ENTRY {
    UNICODE_STRING ClientName;
    UNICODE_STRING ClientRealm;
    UNICODE_STRING ServerName;
    UNICODE_STRING ServerRealm;
    LARGE_INTEGER  StartTime;
    LARGE_INTEGER  EndTime;
    LARGE_INTEGER  RenewTime;
    LONG           EncryptionType;
    ULONG          TicketFlags;
    ULONG          SessionKeyType;
    ULONG          BranchId;
} PH_CACHE_ENTRY, *PPH_CACHE_ENTRY;

typedef struct _PH_CACHE_REQ {
    ULONG MessageType;
    LUID  LogonId;
} PH_CACHE_REQ, *PPH_CACHE_REQ;

typedef struct _PH_CACHE_RESP {
    ULONG          MessageType;
    ULONG          CountOfTickets;
    PH_CACHE_ENTRY Tickets[1];
} PH_CACHE_RESP, *PPH_CACHE_RESP;
