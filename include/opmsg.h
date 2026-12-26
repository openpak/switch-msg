#ifndef OPMSG_H
#define OPMSG_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Named IPC service registered by openpak-msgd with sm:. */
#define OPMSG_SERVICE_NAME       "opmsg"
#define OPMSG_MAX_SESSIONS       4

/* Fixed protocol and cache limits. */
#define OPMSG_MAX_CONVERSATIONS  10
#define OPMSG_MAX_MESSAGES       16
#define OPMSG_ID_MAX             64
#define OPMSG_PEER_ID_MAX        64
#define OPMSG_USERNAME_MAX       64
#define OPMSG_PREVIEW_MAX        96
#define OPMSG_TIMESTAMP_MAX      40
#define OPMSG_BODY_MAX           256
#define OPMSG_SEND_BODY_MAX      512
#define OPMSG_OVERLAY_INPUT_MAX  160
#define OPMSG_QUICK_REPLY_COUNT  12
#define OPMSG_QUICK_REPLY_MAX    64
#define OPMSG_MAX_PROFILES       8
#define OPMSG_NICKNAME_MAX       40

/* Native HOS overlayDisp (010000000000100C) notification payload layout. */
#define OPMSG_OVLN_SOURCE        "overlay"
#define OPMSG_OVLN_TAG           10001U
#define OPMSG_OVLN_DATA_SIZE     0x50U
#define OPMSG_OVLN_NSA_ID_OFFSET 0x48U

/* Default SD paths. */
#define OPMSG_TOKEN_PATH         "sdmc:/atmosphere/config/openpak/msg_token.json"
#define OPMSG_QUICK_REPLIES_PATH "sdmc:/atmosphere/config/openpak/quick_replies.txt"
#define OPMSG_DEFAULT_BASE_URL   "https://lp1.nso.nintendo.net"

/* CMIF IPC command IDs served on "opmsg". */
typedef enum OpmsgCommand {
    OPMSG_CMD_GET_STATUS         = 0, /* out: OpmsgStatus */
    OPMSG_CMD_LIST_CONVERSATIONS = 1, /* out: u32 count, HipcMapAlias Out OpmsgConversation[10] */
    OPMSG_CMD_LIST_MESSAGES      = 2, /* in: char peer_id[64], out: u32 count, HipcMapAlias Out OpmsgMessage[16] */
    OPMSG_CMD_SEND_MESSAGE       = 3, /* in: char peer_id[64], HipcMapAlias In char body[512], out: u32 result_code */
    OPMSG_CMD_MARK_READ          = 4, /* in: char peer_id[64] */
    OPMSG_CMD_REFRESH_NOW        = 5, /* signals poller thread to wake immediately */
    OPMSG_CMD_LIST_PROFILES      = 6, /* out: u32 count, HipcMapAlias Out OpmsgProfile[8] */
    OPMSG_CMD_SELECT_PROFILE     = 7, /* in: uint64_t uid[2] ({0,0} = Auto follow last opened user) */
    OPMSG_CMD_DISCORD_NOTICE     = 8  /* No payload. Generic notification only. */
} OpmsgCommand;

/* Result/status codes returned in OpmsgStatus.last_error and SendMessage. */
typedef enum OpmsgError {
    OPMSG_OK                    = 0,
    OPMSG_ERR_NOT_AUTHENTICATED = 1,
    OPMSG_ERR_OFFLINE           = 2,
    OPMSG_ERR_INVALID_ARG       = 3,
    OPMSG_ERR_BUSY              = 4,
    OPMSG_ERR_NETWORK           = 5,
    OPMSG_ERR_HTTP              = 6,
    OPMSG_ERR_PARSE             = 7,
    OPMSG_ERR_QUEUE_FULL        = 8,
    OPMSG_ERR_INTERNAL          = 9
} OpmsgError;

/*
 * Fixed-size, naturally aligned, zero-padding IPC structures.
 * All char arrays are NUL-terminated UTF-8 strings.
 */
typedef struct OpmsgStatus {
    uint32_t connected;
    uint32_t authenticated;
    uint32_t unread_count;
    uint32_t last_error;
    char     latest_id[OPMSG_ID_MAX];
    char     active_nickname[OPMSG_NICKNAME_MAX];
    uint32_t profile_count;
    uint32_t pinned;
} OpmsgStatus;

typedef struct OpmsgProfile {
    uint64_t uid[2];
    uint64_t nsa_id;
    char     nickname[OPMSG_NICKNAME_MAX];
    uint32_t active;
    uint32_t linked;
} OpmsgProfile;

typedef struct OpmsgConversation {
    char     peer_id[OPMSG_PEER_ID_MAX];
    char     username[OPMSG_USERNAME_MAX];
    uint64_t nsa_id;
    char     preview[OPMSG_PREVIEW_MAX];
    char     last_sent_at[OPMSG_TIMESTAMP_MAX];
    uint32_t unread;
    uint32_t reserved;
} OpmsgConversation;

typedef struct OpmsgMessage {
    char     id[OPMSG_ID_MAX];
    char     body[OPMSG_BODY_MAX];
    char     sent_at[OPMSG_TIMESTAMP_MAX];
    uint32_t mine;
    uint32_t reserved;
} OpmsgMessage;

/* Fixed-size inline input wrapper for peer_id arguments. */
typedef struct OpmsgPeerId {
    char peer_id[OPMSG_PEER_ID_MAX];
} OpmsgPeerId;

/* Fixed-size inline input wrapper for AccountUid arguments. */
typedef struct OpmsgProfileUid {
    uint64_t uid[2];
} OpmsgProfileUid;

#ifdef __cplusplus
#define OPMSG_STATIC_ASSERT static_assert
#else
#define OPMSG_STATIC_ASSERT _Static_assert
#endif

OPMSG_STATIC_ASSERT(sizeof(OpmsgStatus) == 128, "OpmsgStatus size mismatch");
OPMSG_STATIC_ASSERT(offsetof(OpmsgStatus, active_nickname) == 80, "OpmsgStatus.active_nickname offset mismatch");
OPMSG_STATIC_ASSERT(offsetof(OpmsgStatus, profile_count) == 120, "OpmsgStatus.profile_count offset mismatch");
OPMSG_STATIC_ASSERT(sizeof(OpmsgProfile) == 72, "OpmsgProfile size mismatch");
OPMSG_STATIC_ASSERT(offsetof(OpmsgProfile, nsa_id) == 16, "OpmsgProfile.nsa_id offset mismatch");
OPMSG_STATIC_ASSERT(offsetof(OpmsgProfile, nickname) == 24, "OpmsgProfile.nickname offset mismatch");
OPMSG_STATIC_ASSERT(offsetof(OpmsgProfile, active) == 64, "OpmsgProfile.active offset mismatch");
OPMSG_STATIC_ASSERT(sizeof(OpmsgConversation) == 280, "OpmsgConversation size mismatch");
OPMSG_STATIC_ASSERT(offsetof(OpmsgConversation, nsa_id) == 128, "OpmsgConversation.nsa_id offset mismatch");
OPMSG_STATIC_ASSERT(sizeof(OpmsgMessage) == 368, "OpmsgMessage size mismatch");
OPMSG_STATIC_ASSERT(sizeof(OpmsgPeerId) == 64, "OpmsgPeerId size mismatch");
OPMSG_STATIC_ASSERT(sizeof(OpmsgProfileUid) == 16, "OpmsgProfileUid size mismatch");

#ifdef __cplusplus
}
#endif

#endif /* OPMSG_H */
