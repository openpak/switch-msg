#ifndef OPMSG_CLIENT_H
#define OPMSG_CLIENT_H

#include <string.h>
#include <switch.h>
#include "opmsg.h"

#ifdef __cplusplus
extern "C" {
#endif

static inline Result opmsgConnect(Service *out) {
    if (!out) return MAKERESULT(Module_Libnx, LibnxError_BadInput);
    memset(out, 0, sizeof(*out));
    return smGetService(out, OPMSG_SERVICE_NAME);
}

static inline void opmsgClose(Service *s) {
    if (s && serviceIsActive(s)) {
        serviceClose(s);
    }
}

static inline bool opmsgIsConnected(Service *s) {
    return s != NULL && serviceIsActive(s);
}

static inline void opmsgFillPeerId(OpmsgPeerId *dst, const char *peer_id) {
    memset(dst, 0, sizeof(*dst));
    if (!peer_id) return;
    size_t n = strlen(peer_id);
    if (n >= OPMSG_PEER_ID_MAX) n = OPMSG_PEER_ID_MAX - 1;
    memcpy(dst->peer_id, peer_id, n);
}

static inline Result opmsgGetStatus(Service *s, OpmsgStatus *out_status) {
    if (!s || !out_status) return MAKERESULT(Module_Libnx, LibnxError_BadInput);
    memset(out_status, 0, sizeof(*out_status));
    return serviceDispatchOut(s, OPMSG_CMD_GET_STATUS, *out_status);
}

static inline Result opmsgListConversations(
    Service *s,
    OpmsgConversation *out_convs,
    uint32_t max_convs,
    uint32_t *out_count
) {
    if (!s || !out_count || (max_convs > 0 && !out_convs)) {
        return MAKERESULT(Module_Libnx, LibnxError_BadInput);
    }
    if (max_convs > OPMSG_MAX_CONVERSATIONS) {
        max_convs = OPMSG_MAX_CONVERSATIONS;
    }
    uint32_t count = 0;
    Result rc = serviceDispatchOut(s, OPMSG_CMD_LIST_CONVERSATIONS, count,
        .buffer_attrs = { SfBufferAttr_HipcMapAlias | SfBufferAttr_Out },
        .buffers = { { out_convs, (size_t)max_convs * sizeof(OpmsgConversation) } },
    );
    if (R_SUCCEEDED(rc)) {
        *out_count = count;
    } else {
        *out_count = 0;
    }
    return rc;
}

static inline Result opmsgListMessages(
    Service *s,
    const char *peer_id,
    OpmsgMessage *out_msgs,
    uint32_t max_msgs,
    uint32_t *out_count
) {
    if (!s || !peer_id || !out_count || (max_msgs > 0 && !out_msgs)) {
        return MAKERESULT(Module_Libnx, LibnxError_BadInput);
    }
    if (max_msgs > OPMSG_MAX_MESSAGES) {
        max_msgs = OPMSG_MAX_MESSAGES;
    }
    OpmsgPeerId in_peer;
    opmsgFillPeerId(&in_peer, peer_id);

    uint32_t count = 0;
    Result rc = serviceDispatchInOut(s, OPMSG_CMD_LIST_MESSAGES, in_peer, count,
        .buffer_attrs = { SfBufferAttr_HipcMapAlias | SfBufferAttr_Out },
        .buffers = { { out_msgs, (size_t)max_msgs * sizeof(OpmsgMessage) } },
    );
    if (R_SUCCEEDED(rc)) {
        *out_count = count;
    } else {
        *out_count = 0;
    }
    return rc;
}

static inline Result opmsgSendMessage(
    Service *s,
    const char *peer_id,
    const char *body,
    uint32_t *out_result_code
) {
    if (!s || !peer_id || !body || !out_result_code) {
        return MAKERESULT(Module_Libnx, LibnxError_BadInput);
    }
    OpmsgPeerId in_peer;
    opmsgFillPeerId(&in_peer, peer_id);

    char body_buf[OPMSG_SEND_BODY_MAX];
    memset(body_buf, 0, sizeof(body_buf));
    size_t blen = strlen(body);
    if (blen >= OPMSG_SEND_BODY_MAX) blen = OPMSG_SEND_BODY_MAX - 1;
    memcpy(body_buf, body, blen);

    uint32_t result_code = OPMSG_ERR_INTERNAL;
    Result rc = serviceDispatchInOut(s, OPMSG_CMD_SEND_MESSAGE, in_peer, result_code,
        .buffer_attrs = { SfBufferAttr_HipcMapAlias | SfBufferAttr_In },
        .buffers = { { body_buf, sizeof(body_buf) } },
    );
    if (R_SUCCEEDED(rc)) {
        *out_result_code = result_code;
    } else {
        *out_result_code = OPMSG_ERR_INTERNAL;
    }
    return rc;
}

static inline Result opmsgMarkRead(Service *s, const char *peer_id) {
    if (!s || !peer_id) return MAKERESULT(Module_Libnx, LibnxError_BadInput);
    OpmsgPeerId in_peer;
    opmsgFillPeerId(&in_peer, peer_id);
    return serviceDispatchIn(s, OPMSG_CMD_MARK_READ, in_peer);
}

static inline Result opmsgRefreshNow(Service *s) {
    if (!s) return MAKERESULT(Module_Libnx, LibnxError_BadInput);
    return serviceDispatch(s, OPMSG_CMD_REFRESH_NOW);
}

static inline Result opmsgListProfiles(
    Service *s,
    OpmsgProfile *out_profiles,
    uint32_t max_profiles,
    uint32_t *out_count
) {
    if (!s || !out_count || (max_profiles > 0 && !out_profiles)) {
        return MAKERESULT(Module_Libnx, LibnxError_BadInput);
    }
    if (max_profiles > OPMSG_MAX_PROFILES) {
        max_profiles = OPMSG_MAX_PROFILES;
    }
    uint32_t count = 0;
    Result rc = serviceDispatchOut(s, OPMSG_CMD_LIST_PROFILES, count,
        .buffer_attrs = { SfBufferAttr_HipcMapAlias | SfBufferAttr_Out },
        .buffers = { { out_profiles, (size_t)max_profiles * sizeof(OpmsgProfile) } },
    );
    if (R_SUCCEEDED(rc)) {
        *out_count = count;
    } else {
        *out_count = 0;
    }
    return rc;
}

/* Selects a profile by uid[2]. Pass NULL or {0, 0} for Auto mode (follow last opened user). */
static inline Result opmsgSelectProfile(Service *s, const uint64_t uid[2]) {
    if (!s) return MAKERESULT(Module_Libnx, LibnxError_BadInput);
    OpmsgProfileUid in_uid;
    memset(&in_uid, 0, sizeof(in_uid));
    if (uid) {
        in_uid.uid[0] = uid[0];
        in_uid.uid[1] = uid[1];
    }
    return serviceDispatchIn(s, OPMSG_CMD_SELECT_PROFILE, in_uid);
}

#ifdef __cplusplus
}
#endif

#endif /* OPMSG_CLIENT_H */
