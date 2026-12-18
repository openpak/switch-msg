#define TESLA_INIT_IMPL
#include <tesla.hpp>

#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

#include "opmsg.h"
#include "opmsg_client.h"

namespace {

constexpr const char *kOverlayTitle = "OpenPak Messages";
constexpr u64 kRefreshIntervalNs    = 2000000000ULL; /* 2 s */

Service g_opmsg = {};
bool    g_opmsg_ready = false;
bool    g_thread_force_refresh = false;
bool    g_inbox_force_refresh = false;
std::string g_send_banner;

/* Scratch buffers in BSS rather than ovlloader's small thread stack. */
OpmsgProfile      g_tmp_profiles[OPMSG_MAX_PROFILES];
OpmsgConversation g_tmp_convs[OPMSG_MAX_CONVERSATIONS];
OpmsgMessage      g_tmp_msgs[OPMSG_MAX_MESSAGES];

u64 nowNs() {
    return armTicksToNs(armGetSystemTick());
}

void tryConnectOpmsg() {
    if (g_opmsg_ready && opmsgIsConnected(&g_opmsg)) {
        return;
    }
    opmsgClose(&g_opmsg);
    g_opmsg_ready = false;
    Result rc = MAKERESULT(Module_Libnx, LibnxError_NotFound);
    tsl::hlp::doWithSmSession([&rc]() {
        rc = opmsgConnect(&g_opmsg);
    });
    g_opmsg_ready = R_SUCCEEDED(rc) && opmsgIsConnected(&g_opmsg);
}

void disconnectOpmsg() {
    if (g_opmsg_ready) {
        opmsgClose(&g_opmsg);
        g_opmsg_ready = false;
    }
}

const char *errorLabel(uint32_t err) {
    switch (err) {
        case OPMSG_OK:                    return "Sent";
        case OPMSG_ERR_NOT_AUTHENTICATED: return "Not signed in";
        case OPMSG_ERR_OFFLINE:           return "Offline";
        case OPMSG_ERR_INVALID_ARG:       return "Empty message";
        case OPMSG_ERR_QUEUE_FULL:        return "Send queue full";
        case OPMSG_ERR_NETWORK:           return "Network error";
        case OPMSG_ERR_HTTP:              return "Server error";
        default:                          return "Send failed";
    }
}

void popLastUtf8Char(std::string &s) {
    while (!s.empty()) {
        unsigned char c = static_cast<unsigned char>(s.back());
        s.pop_back();
        if ((c & 0xC0U) != 0x80U) break;
    }
}

std::string sanitizeSingleLine(const char *src, size_t maxBytes) {
    std::string out;
    if (!src) return out;
    for (size_t i = 0; src[i] != '\0' && out.size() < maxBytes; i++) {
        char c = src[i];
        if (c == '\r' || c == '\n' || c == '\t') {
            out.push_back(' ');
        } else {
            out.push_back(c);
        }
    }
    /* Avoid ending on a broken UTF-8 codepoint. */
    while (!out.empty() && (static_cast<unsigned char>(out.back()) & 0xC0U) == 0x80U) {
        out.pop_back();
    }
    if (!out.empty()) {
        unsigned char lead = static_cast<unsigned char>(out.back());
        if (lead >= 0xC0U) out.pop_back();
    }
    return out;
}

std::vector<std::string> loadQuickReplies() {
    std::vector<std::string> items;

    tsl::hlp::doWithSDCardHandle([&items]() {
        FILE *f = std::fopen(OPMSG_QUICK_REPLIES_PATH, "rb");
        if (!f) return;
        char line[128];
        while (items.size() < OPMSG_QUICK_REPLY_COUNT && std::fgets(line, sizeof(line), f)) {
            std::string s(line);
            size_t start = s.find_first_not_of(" \t\r\n");
            if (start == std::string::npos) continue;
            size_t end = s.find_last_not_of(" \t\r\n");
            s = s.substr(start, end - start + 1);
            if (s.empty() || s[0] == '#') continue;
            if (s.size() >= OPMSG_QUICK_REPLY_MAX) {
                s = sanitizeSingleLine(s.c_str(), OPMSG_QUICK_REPLY_MAX - 1);
            }
            if (!s.empty()) items.push_back(s);
        }
        std::fclose(f);
    });

    if (items.empty()) {
        items = {
            "In a match",
            "One sec!",
            "On my way!",
            "Join my lobby",
            "Can't right now",
            "GG!"
        };
    }
    return items;
}

/*
 * libtesla's List::clear() defers clearing m_items until draw() and leaves
 * queued m_itemsToAdd intact, so two rebuilds before a frame (e.g. createUI()
 * followed by onShow() -> update()) duplicate every row. Clear queued entries
 * immediately here and also free any unconsumed m_itemsToAdd on destruction.
 */
class SafeList : public tsl::elm::List {
public:
    ~SafeList() override {
        for (auto &[idx, elem] : this->m_itemsToAdd) {
            (void)idx;
            delete elem;
        }
        this->m_itemsToAdd.clear();
    }

    void clearNow() {
        for (auto &[idx, elem] : this->m_itemsToAdd) {
            (void)idx;
            delete elem;
        }
        this->m_itemsToAdd.clear();
        this->m_itemsToRemove.clear();
        this->m_clearList = true;
    }
};

std::string formatProfileLabel(const OpmsgStatus &st) {
    if (st.active_nickname[0] == '\0') {
        return "Not signed in";
    }
    std::string nick = sanitizeSingleLine(st.active_nickname, 20);
    if (nick.empty()) {
        return "Not signed in";
    }
    if (std::strcmp(st.active_nickname, "Manual token") == 0) {
        return nick;
    }
    return st.pinned ? nick : ("Auto: " + nick);
}

/* ---- Screen 4: Profile Switcher -------------------------------------------------------- */

class ProfileGui : public tsl::Gui {
public:
    ProfileGui() = default;

    virtual tsl::elm::Element *createUI() override {
        m_frame = new tsl::elm::OverlayFrame("Switch Profile", "Select active account");
        m_list = new SafeList();
        populate();
        m_frame->setContent(m_list);
        return m_frame;
    }

    virtual void update() override {
        if (m_pendingGoBack) {
            m_pendingGoBack = false;
            tsl::goBack();
            return;
        }
    }

private:
    void selectUid(const uint64_t uid[2]) {
        if (!g_opmsg_ready || !opmsgIsConnected(&g_opmsg)) {
            m_frame->setSubtitle("openpak-msgd not running");
            return;
        }
        Result rc = opmsgSelectProfile(&g_opmsg, uid);
        if (R_FAILED(rc)) {
            disconnectOpmsg();
            m_frame->setSubtitle("IPC error");
            return;
        }
        g_inbox_force_refresh = true;
        m_pendingGoBack = true;
    }

    void populate() {
        this->removeFocus();
        m_list->clearNow();

        tryConnectOpmsg();
        if (!g_opmsg_ready || !opmsgIsConnected(&g_opmsg)) {
            m_frame->setSubtitle("openpak-msgd not running");
            m_list->addItem(new tsl::elm::ListItem("openpak-msgd not running", ""));
            this->restoreFocus();
            return;
        }

        OpmsgStatus st = {};
        Result st_rc = opmsgGetStatus(&g_opmsg, &st);
        if (R_FAILED(st_rc)) {
            disconnectOpmsg();
            m_frame->setSubtitle("IPC error");
            m_list->addItem(new tsl::elm::ListItem("Failed to read status", ""));
            this->restoreFocus();
            return;
        }

        std::memset(g_tmp_profiles, 0, sizeof(g_tmp_profiles));
        uint32_t count = 0;
        Result rc = opmsgListProfiles(&g_opmsg, g_tmp_profiles, OPMSG_MAX_PROFILES, &count);
        if (R_FAILED(rc)) {
            disconnectOpmsg();
            m_frame->setSubtitle("IPC error");
            m_list->addItem(new tsl::elm::ListItem("Failed to list profiles", ""));
            this->restoreFocus();
            return;
        }

        bool isManual = (std::strcmp(st.active_nickname, "Manual token") == 0);
        if (isManual) {
            m_frame->setSubtitle("Using msg_token.json override");
        } else {
            m_frame->setSubtitle(formatProfileLabel(st));
        }

        m_list->addItem(new tsl::elm::CategoryHeader("Mode"));
        auto *autoItem = new tsl::elm::ListItem(
            "Auto (follow active user)",
            (!st.pinned && !isManual) ? "\u2713" : ""
        );
        autoItem->setClickListener([this](u64 keys) {
            if (keys & HidNpadButton_A) {
                uint64_t zero[2] = { 0, 0 };
                this->selectUid(zero);
                return true;
            }
            return false;
        });
        m_list->addItem(autoItem);

        m_list->addItem(new tsl::elm::CategoryHeader("Profiles"));
        if (count == 0) {
            m_list->addItem(new tsl::elm::ListItem("No local profiles found", ""));
        } else {
            for (uint32_t i = 0; i < count; i++) {
                const OpmsgProfile &p = g_tmp_profiles[i];
                std::string name = sanitizeSingleLine(
                    p.nickname[0] ? p.nickname : "User", OPMSG_NICKNAME_MAX - 1
                );
                if (!p.linked) {
                    auto *item = new tsl::elm::ListItem(name, "(unlinked)");
                    item->setClickListener([this](u64 keys) {
                        if (keys & HidNpadButton_A) {
                            m_frame->setSubtitle("Profile is not linked");
                            return true;
                        }
                        return false;
                    });
                    m_list->addItem(item);
                } else {
                    auto *item = new tsl::elm::ListItem(name, p.active ? "\u2713" : "");
                    uint64_t u0 = p.uid[0];
                    uint64_t u1 = p.uid[1];
                    item->setClickListener([this, u0, u1](u64 keys) {
                        if (keys & HidNpadButton_A) {
                            uint64_t uid[2] = { u0, u1 };
                            this->selectUid(uid);
                            return true;
                        }
                        return false;
                    });
                    m_list->addItem(item);
                }
            }
        }

        this->restoreFocus();
    }

    tsl::elm::OverlayFrame *m_frame = nullptr;
    SafeList               *m_list = nullptr;
    bool                    m_pendingGoBack = false;
};

/* ---- Screen 3: Compact QWERTY Keyboard ------------------------------------------------- */

class KeyboardGui : public tsl::Gui {
public:
    KeyboardGui(std::string peerId, std::string peerName)
        : m_peerId(std::move(peerId)), m_peerName(std::move(peerName)) {}

    virtual tsl::elm::Element *createUI() override {
        auto *frame = new tsl::elm::OverlayFrame(
            "Reply",
            sanitizeSingleLine(m_peerName.c_str(), 40)
        );

        auto *drawer = new tsl::elm::CustomDrawer(
            [this](tsl::gfx::Renderer *r, s32 x, s32 y, s32 w, s32 h) {
                this->drawKeyboard(r, x, y, w, h);
            }
        );

        frame->setContent(drawer);
        return frame;
    }

    virtual void update() override {
        if (m_pendingSubmit) {
            m_pendingSubmit = false;
            performSubmit();
            tsl::goBack();
            return;
        }
        if (m_pendingGoBack) {
            m_pendingGoBack = false;
            tsl::goBack();
            return;
        }
    }

    virtual bool handleInput(
        u64 keysDown,
        u64 keysHeld,
        const HidTouchState &touchPos,
        HidAnalogStickState joyStickPosLeft,
        HidAnalogStickState joyStickPosRight
    ) override {
        (void)keysHeld;
        (void)joyStickPosLeft;
        (void)joyStickPosRight;

        if (m_pendingSubmit || m_pendingGoBack) {
            return true;
        }

        if (keysDown & HidNpadButton_AnyUp) {
            m_row = (m_row + kRowCount - 1) % kRowCount;
            clampCol();
            return true;
        }
        if (keysDown & HidNpadButton_AnyDown) {
            m_row = (m_row + 1) % kRowCount;
            clampCol();
            return true;
        }
        if (keysDown & HidNpadButton_AnyLeft) {
            int len = rowLen(m_row);
            m_col = (m_col + len - 1) % len;
            return true;
        }
        if (keysDown & HidNpadButton_AnyRight) {
            int len = rowLen(m_row);
            m_col = (m_col + 1) % len;
            return true;
        }
        if (keysDown & HidNpadButton_A) {
            activateKey(m_row, m_col);
            return true;
        }
        if (keysDown & HidNpadButton_B) {
            if (!m_text.empty()) {
                popLastUtf8Char(m_text);
            } else {
                m_pendingGoBack = true;
            }
            return true;
        }
        if (keysDown & HidNpadButton_Y) {
            appendChar(' ');
            return true;
        }
        if (keysDown & HidNpadButton_X) {
            m_shift = !m_shift;
            return true;
        }
        if (keysDown & HidNpadButton_Plus) {
            requestSubmit();
            return true;
        }
        if (keysDown & HidNpadButton_L) {
            m_pendingGoBack = true;
            return true;
        }

        /* Simple touch tap hit-test on key rectangles. */
        bool touching = (touchPos.x > 0 || touchPos.y > 0) && touchPos.x < tsl::cfg::FramebufferWidth;
        if (touching && !m_wasTouching) {
            handleTouch(static_cast<s32>(touchPos.x), static_cast<s32>(touchPos.y));
        }
        m_wasTouching = touching;

        return false;
    }

private:
    static constexpr int kRowCount = 5;
    static constexpr const char *kLower[4] = {
        "1234567890",
        "qwertyuiop",
        "asdfghjkl",
        "zxcvbnm,."
    };
    static constexpr const char *kUpper[4] = {
        "1234567890",
        "QWERTYUIOP",
        "ASDFGHJKL",
        "ZXCVBNM!?"
    };
    static constexpr const char *kActions[4] = { "Shift", "Space", "Back", "Send" };

    struct KeyRect { s32 x, y, w, h; };

    int rowLen(int r) const {
        if (r < 4) return static_cast<int>(std::strlen(kLower[r]));
        return 4;
    }

    void clampCol() {
        int len = rowLen(m_row);
        if (m_col >= len) m_col = len - 1;
        if (m_col < 0) m_col = 0;
    }

    void appendChar(char ch) {
        if (m_text.size() < OPMSG_OVERLAY_INPUT_MAX) {
            m_text.push_back(ch);
        }
    }

    void requestSubmit() {
        if (m_text.empty()) {
            m_status = "Type a message first";
            return;
        }
        m_pendingSubmit = true;
    }

    void performSubmit() {
        if (m_text.empty()) {
            return;
        }
        if (!g_opmsg_ready || !opmsgIsConnected(&g_opmsg)) {
            g_send_banner = "openpak-msgd not running";
            return;
        }
        uint32_t res = OPMSG_ERR_INTERNAL;
        Result rc = opmsgSendMessage(&g_opmsg, m_peerId.c_str(), m_text.c_str(), &res);
        if (R_FAILED(rc)) {
            disconnectOpmsg();
            g_send_banner = "IPC error";
        } else {
            g_send_banner = errorLabel(res);
            g_thread_force_refresh = true;
            g_inbox_force_refresh = true;
        }
    }

    void activateKey(int r, int c) {
        m_status.clear();
        if (r < 4) {
            const char *row = m_shift ? kUpper[r] : kLower[r];
            if (c >= 0 && c < static_cast<int>(std::strlen(row))) {
                appendChar(row[c]);
            }
            return;
        }
        switch (c) {
            case 0: m_shift = !m_shift; break;
            case 1: appendChar(' '); break;
            case 2: popLastUtf8Char(m_text); break;
            case 3: requestSubmit(); break;
            default: break;
        }
    }

    KeyRect computeKeyRect(int r, int c) const {
        const s32 areaX = m_originX + 10;
        const s32 areaW = m_areaW - 20;
        const s32 startY = m_originY + 185;
        const s32 gap = 4;
        const s32 keyH = 48;
        const s32 y = startY + r * (keyH + 6);

        if (r < 4) {
            int n = rowLen(r);
            s32 keyW = (areaW - gap * 9) / 10;
            s32 totalW = n * keyW + (n - 1) * gap;
            s32 startX = areaX + (areaW - totalW) / 2;
            return { startX + c * (keyW + gap), y, keyW, keyH };
        }

        /* Action row weights: Shift(2), Space(4), Back(2), Send(2) = 10 units */
        static constexpr int weights[4] = { 2, 4, 2, 2 };
        s32 usable = areaW - gap * 3;
        s32 curX = areaX;
        for (int i = 0; i < 4; i++) {
            s32 kw = (usable * weights[i]) / 10;
            if (i == 3) kw = (areaX + areaW) - curX;
            if (i == c) return { curX, y, kw, keyH };
            curX += kw + gap;
        }
        return { areaX, y, 0, keyH };
    }

    void handleTouch(s32 tx, s32 ty) {
        if (m_areaW <= 0) return;
        for (int r = 0; r < kRowCount; r++) {
            int n = rowLen(r);
            for (int c = 0; c < n; c++) {
                KeyRect kr = computeKeyRect(r, c);
                if (tx >= kr.x && tx < kr.x + kr.w && ty >= kr.y && ty < kr.y + kr.h) {
                    m_row = r;
                    m_col = c;
                    activateKey(r, c);
                    return;
                }
            }
        }
    }

    void drawKeyboard(tsl::gfx::Renderer *r, s32 x, s32 y, s32 w, s32 h) {
        (void)h;
        m_originX = x;
        m_originY = y;
        m_areaW = w;

        const tsl::Color bgBox    = r->a({ 0x2, 0x2, 0x3, 0xF });
        const tsl::Color keyBg    = r->a({ 0x3, 0x3, 0x3, 0xF });
        const tsl::Color keyAct   = r->a({ 0x0, 0x9, 0xA, 0xF });
        const tsl::Color keySel   = r->a(tsl::style::color::ColorHighlight);
        const tsl::Color textCol  = r->a(tsl::style::color::ColorText);
        const tsl::Color darkCol  = r->a({ 0x0, 0x0, 0x0, 0xF });
        const tsl::Color dimCol   = r->a(tsl::style::color::ColorDescription);
        const tsl::Color frameCol = r->a(tsl::style::color::ColorFrame);

        /* Text input preview box */
        const s32 boxX = x + 12;
        const s32 boxY = y + 18;
        const s32 boxW = w - 24;
        const s32 boxH = 128;
        r->drawRect(boxX - 1, boxY - 1, boxW + 2, boxH + 2, frameCol);
        r->drawRect(boxX, boxY, boxW, boxH, bgBox);

        std::string preview = m_text + "_";
        const size_t charsPerLine = 26;
        s32 lineY = boxY + 26;
        for (size_t off = 0; off < preview.size() && lineY < boxY + boxH - 12; off += charsPerLine) {
            std::string line = preview.substr(off, charsPerLine);
            r->drawString(line.c_str(), false, boxX + 10, lineY, 18, textCol, boxW - 20);
            lineY += 22;
        }

        char counter[32];
        std::snprintf(counter, sizeof(counter), "%zu / %u", m_text.size(), OPMSG_OVERLAY_INPUT_MAX);
        r->drawString(counter, false, boxX + boxW - 78, boxY + boxH + 22, 15, dimCol);
        if (!m_status.empty()) {
            r->drawString(m_status.c_str(), false, boxX, boxY + boxH + 22, 15, r->a({ 0xF, 0x6, 0x4, 0xF }));
        }

        /* Keys */
        for (int row = 0; row < kRowCount; row++) {
            int n = rowLen(row);
            for (int col = 0; col < n; col++) {
                KeyRect kr = computeKeyRect(row, col);
                bool selected = (row == m_row && col == m_col);
                bool isShiftOn = (row == 4 && col == 0 && m_shift);
                bool isSend = (row == 4 && col == 3);

                tsl::Color fill = keyBg;
                if (isShiftOn || isSend) fill = keyAct;
                if (selected) fill = keySel;

                r->drawRect(kr.x, kr.y, kr.w, kr.h, fill);

                char single[2] = { 0, 0 };
                const char *label = nullptr;
                float fontSize = 20.0f;
                if (row < 4) {
                    single[0] = (m_shift ? kUpper[row] : kLower[row])[col];
                    label = single;
                } else {
                    label = (col == 0 && m_shift) ? "SHIFT" : kActions[col];
                    fontSize = 16.0f;
                }

                auto [tw, th] = r->drawString(label, false, 0, 0, fontSize, tsl::style::color::ColorTransparent);
                (void)th;
                s32 tx = kr.x + (kr.w - static_cast<s32>(tw)) / 2;
                s32 ty = kr.y + (kr.h / 2) + 7;
                r->drawString(label, false, tx, ty, fontSize, selected ? darkCol : textCol);
            }
        }

        /* Shortcut hint line */
        const s32 hintY = y + 478;
        r->drawString(
            "\uE0E0 Key  \uE0E1 Back  \uE0E3 Space  \uE0E2 Shift",
            false, x + 16, hintY, 15, dimCol
        );
        r->drawString(
            "\uE0EF Send   \uE0E4 Cancel",
            false, x + 16, hintY + 24, 15, dimCol
        );
    }

    std::string m_peerId;
    std::string m_peerName;
    std::string m_text;
    std::string m_status;
    int  m_row = 1;
    int  m_col = 0;
    bool m_shift = false;
    bool m_wasTouching = false;
    bool m_pendingSubmit = false;
    bool m_pendingGoBack = false;
    s32  m_originX = 0;
    s32  m_originY = 0;
    s32  m_areaW = 0;
};

/* ---- Screen 2: Thread View + Quick Reply ----------------------------------------------- */

class ThreadGui : public tsl::Gui {
public:
    ThreadGui(std::string peerId, std::string peerName)
        : m_peerId(std::move(peerId)), m_peerName(std::move(peerName)) {}

    virtual tsl::elm::Element *createUI() override {
        m_frame = new tsl::elm::OverlayFrame(
            sanitizeSingleLine(m_peerName.c_str(), 22),
            "X: Refresh"
        );
        m_list = new SafeList();
        m_presets = loadQuickReplies();

        if (g_opmsg_ready && opmsgIsConnected(&g_opmsg)) {
            opmsgMarkRead(&g_opmsg, m_peerId.c_str());
            g_inbox_force_refresh = true;
        }

        reload(true);
        g_thread_force_refresh = false;
        m_frame->setContent(m_list);
        return m_frame;
    }

    virtual void update() override {
        if (m_pendingOpenProfiles) {
            m_pendingOpenProfiles = false;
            tryConnectOpmsg();
            if (g_opmsg_ready) {
                tsl::changeTo<ProfileGui>();
                return;
            }
        }
        if (!g_send_banner.empty()) {
            m_frame->setSubtitle(g_send_banner + "  •  X: Refresh");
            g_send_banner.clear();
        }
        u64 now = nowNs();
        if (g_thread_force_refresh || (now - m_lastRefreshNs) >= kRefreshIntervalNs) {
            g_thread_force_refresh = false;
            reload(false);
        }
    }

    virtual bool handleInput(
        u64 keysDown,
        u64 keysHeld,
        const HidTouchState &touchPos,
        HidAnalogStickState joyStickPosLeft,
        HidAnalogStickState joyStickPosRight
    ) override {
        (void)keysHeld;
        (void)touchPos;
        (void)joyStickPosLeft;
        (void)joyStickPosRight;

        if (keysDown & HidNpadButton_X) {
            tryConnectOpmsg();
            if (g_opmsg_ready) {
                opmsgRefreshNow(&g_opmsg);
            }
            m_frame->setSubtitle("Refreshing...");
            reload(true);
            return true;
        }
        if (keysDown & HidNpadButton_Y) {
            m_pendingOpenProfiles = true;
            return true;
        }
        return false;
    }

private:
    void sendReply(const std::string &body) {
        if (!g_opmsg_ready || !opmsgIsConnected(&g_opmsg)) {
            m_frame->setSubtitle("openpak-msgd not running");
            return;
        }
        uint32_t res = OPMSG_ERR_INTERNAL;
        Result rc = opmsgSendMessage(&g_opmsg, m_peerId.c_str(), body.c_str(), &res);
        if (R_FAILED(rc)) {
            disconnectOpmsg();
            m_frame->setSubtitle("IPC error");
            return;
        }
        m_frame->setSubtitle(std::string(errorLabel(res)) + "  •  X: Refresh");
        g_inbox_force_refresh = true;
        reload(true);
    }

    void reload(bool forceRebuild) {
        m_lastRefreshNs = nowNs();

        std::memset(g_tmp_msgs, 0, sizeof(g_tmp_msgs));
        uint32_t count = 0;
        bool connected = g_opmsg_ready && opmsgIsConnected(&g_opmsg);
        if (connected) {
            Result rc = opmsgListMessages(&g_opmsg, m_peerId.c_str(), g_tmp_msgs, OPMSG_MAX_MESSAGES, &count);
            if (R_FAILED(rc)) {
                disconnectOpmsg();
                connected = false;
                count = 0;
            }
        }

        /* Skip rebuilding when content is unchanged so scroll/focus stay put. */
        if (!forceRebuild && m_loadedOnce && connected == m_lastConnected && count == m_lastCount) {
            bool same = true;
            for (uint32_t i = 0; i < count; i++) {
                if (std::strcmp(g_tmp_msgs[i].id, m_lastMsgs[i].id) != 0 ||
                    std::strcmp(g_tmp_msgs[i].body, m_lastMsgs[i].body) != 0 ||
                    g_tmp_msgs[i].mine != m_lastMsgs[i].mine) {
                    same = false;
                    break;
                }
            }
            if (same) return;
        }

        m_loadedOnce = true;
        m_lastConnected = connected;
        m_lastCount = count;
        if (count > 0) {
            std::memcpy(m_lastMsgs, g_tmp_msgs, count * sizeof(OpmsgMessage));
        }

        this->removeFocus();
        m_list->clearNow();

        if (!connected) {
            m_frame->setSubtitle("openpak-msgd not running");
            m_list->addItem(new tsl::elm::ListItem("openpak-msgd not running", ""));
            m_list->addItem(new tsl::elm::ListItem("Press X to retry, B to exit", ""));
            this->restoreFocus();
            return;
        }

        m_list->addItem(new tsl::elm::CategoryHeader("Messages"));
        if (count == 0) {
            m_list->addItem(new tsl::elm::ListItem("No messages yet", ""));
        } else {
            for (uint32_t i = 0; i < count; i++) {
                std::string sender = g_tmp_msgs[i].mine ? "You: " : (sanitizeSingleLine(m_peerName.c_str(), 18) + ": ");
                std::string line = sender + sanitizeSingleLine(g_tmp_msgs[i].body, OPMSG_BODY_MAX - 1);
                m_list->addItem(new tsl::elm::ListItem(line, ""));
            }
        }

        m_list->addItem(new tsl::elm::CategoryHeader("Quick Reply"));

        auto *typeItem = new tsl::elm::ListItem("Type reply...", "\uE14B");
        typeItem->setClickListener([this](u64 keys) {
            if (keys & HidNpadButton_A) {
                tsl::changeTo<KeyboardGui>(m_peerId, m_peerName);
                return true;
            }
            return false;
        });
        m_list->addItem(typeItem);

        for (const auto &preset : m_presets) {
            auto *item = new tsl::elm::ListItem(preset, "");
            item->setClickListener([this, preset](u64 keys) {
                if (keys & HidNpadButton_A) {
                    this->sendReply(preset);
                    return true;
                }
                return false;
            });
            m_list->addItem(item);
        }

        this->restoreFocus();
    }

    std::string m_peerId;
    std::string m_peerName;
    std::vector<std::string> m_presets;
    tsl::elm::OverlayFrame *m_frame = nullptr;
    SafeList               *m_list = nullptr;

    OpmsgMessage m_lastMsgs[OPMSG_MAX_MESSAGES] = {};
    uint32_t     m_lastCount = 0;
    bool         m_lastConnected = false;
    bool         m_loadedOnce = false;
    bool         m_pendingOpenProfiles = false;
    u64          m_lastRefreshNs = 0;
};

/* ---- Screen 1: Inbox ------------------------------------------------------------------- */

class InboxGui : public tsl::Gui {
public:
    InboxGui() = default;

    virtual tsl::elm::Element *createUI() override {
        m_frame = new tsl::elm::OverlayFrame(kOverlayTitle, "v0.1.0");
        m_list = new SafeList();
        reload(true);
        g_inbox_force_refresh = false;
        m_frame->setContent(m_list);
        return m_frame;
    }

    virtual void update() override {
        if (m_pendingOpenProfiles) {
            m_pendingOpenProfiles = false;
            tryConnectOpmsg();
            if (g_opmsg_ready) {
                tsl::changeTo<ProfileGui>();
                return;
            }
        }
        u64 now = nowNs();
        if (g_inbox_force_refresh || (now - m_lastRefreshNs) >= kRefreshIntervalNs) {
            g_inbox_force_refresh = false;
            reload(false);
        }
    }

    virtual bool handleInput(
        u64 keysDown,
        u64 keysHeld,
        const HidTouchState &touchPos,
        HidAnalogStickState joyStickPosLeft,
        HidAnalogStickState joyStickPosRight
    ) override {
        (void)keysHeld;
        (void)touchPos;
        (void)joyStickPosLeft;
        (void)joyStickPosRight;

        if (keysDown & HidNpadButton_X) {
            tryConnectOpmsg();
            if (g_opmsg_ready) {
                opmsgRefreshNow(&g_opmsg);
            }
            m_frame->setSubtitle("Refreshing...");
            reload(true);
            return true;
        }
        if (keysDown & HidNpadButton_Y) {
            m_pendingOpenProfiles = true;
            return true;
        }
        return false;
    }

private:
    void reload(bool forceRebuild) {
        m_lastRefreshNs = nowNs();

        bool svcUp = g_opmsg_ready && opmsgIsConnected(&g_opmsg);
        OpmsgStatus st = {};
        std::memset(g_tmp_convs, 0, sizeof(g_tmp_convs));
        uint32_t count = 0;

        if (svcUp) {
            Result rc = opmsgGetStatus(&g_opmsg, &st);
            if (R_FAILED(rc)) {
                disconnectOpmsg();
                svcUp = false;
            } else if (st.authenticated) {
                rc = opmsgListConversations(&g_opmsg, g_tmp_convs, OPMSG_MAX_CONVERSATIONS, &count);
                if (R_FAILED(rc)) {
                    disconnectOpmsg();
                    svcUp = false;
                    count = 0;
                }
            }
        }

        if (!forceRebuild && m_loadedOnce && svcUp == m_lastSvcUp &&
            std::memcmp(&st, &m_lastStatus, sizeof(st)) == 0 && count == m_lastCount &&
            (count == 0 || std::memcmp(g_tmp_convs, m_lastConvs, count * sizeof(OpmsgConversation)) == 0)) {
            return;
        }

        m_loadedOnce = true;
        m_lastSvcUp = svcUp;
        m_lastStatus = st;
        m_lastCount = count;
        if (count > 0) {
            std::memcpy(m_lastConvs, g_tmp_convs, count * sizeof(OpmsgConversation));
        }

        this->removeFocus();
        m_list->clearNow();

        if (!svcUp) {
            m_frame->setSubtitle("openpak-msgd not running");
            m_list->addItem(new tsl::elm::CategoryHeader("Status"));
            m_list->addItem(new tsl::elm::ListItem("openpak-msgd not running", ""));
            m_list->addItem(new tsl::elm::ListItem("Enable sysmodule & press X", ""));
            this->restoreFocus();
            return;
        }

        std::string profLabel = formatProfileLabel(st);
        auto addProfileRow = [this, &profLabel]() {
            m_list->addItem(new tsl::elm::CategoryHeader("Account"));
            auto *profItem = new tsl::elm::ListItem("Profile", profLabel + "  \uE14B");
            profItem->setClickListener([](u64 keys) {
                if (keys & HidNpadButton_A) {
                    tsl::changeTo<ProfileGui>();
                    return true;
                }
                return false;
            });
            m_list->addItem(profItem);
        };

        if (!st.authenticated) {
            if (st.active_nickname[0] != '\0') {
                const char *state = (st.last_error == OPMSG_ERR_OFFLINE) ? "Offline" : "Not signed in";
                m_frame->setSubtitle(profLabel + "  •  " + state);
            } else {
                m_frame->setSubtitle("Not signed in");
            }
            m_list->addItem(new tsl::elm::CategoryHeader("Status"));
            if (st.last_error == OPMSG_ERR_OFFLINE && st.active_nickname[0] != '\0') {
                m_list->addItem(new tsl::elm::ListItem("Offline", ""));
                m_list->addItem(new tsl::elm::ListItem("Connect to sign in", ""));
            } else {
                m_list->addItem(new tsl::elm::ListItem("Not signed in", ""));
                m_list->addItem(new tsl::elm::ListItem("Link an account or press Y", ""));
            }
            addProfileRow();
            this->restoreFocus();
            return;
        }

        std::string sub;
        if (!st.connected) {
            sub = profLabel + "  •  Offline";
        } else if (st.unread_count > 0) {
            sub = profLabel + "  •  " + std::to_string(st.unread_count) + " unread";
        } else {
            sub = profLabel + "  •  X: Refresh";
        }
        m_frame->setSubtitle(sub);

        m_list->addItem(new tsl::elm::CategoryHeader("Recent DMs"));
        if (count == 0) {
            m_list->addItem(new tsl::elm::ListItem("No conversations yet", ""));
        } else {
            for (uint32_t i = 0; i < count; i++) {
                std::string peerId(g_tmp_convs[i].peer_id);
                std::string name = sanitizeSingleLine(
                    g_tmp_convs[i].username[0] ? g_tmp_convs[i].username : g_tmp_convs[i].peer_id, 24
                );
                std::string preview = sanitizeSingleLine(g_tmp_convs[i].preview, 48);
                std::string label = (g_tmp_convs[i].unread ? "\u2022 " : "") + name;
                if (!preview.empty()) {
                    label += " \u2014 " + preview;
                }
                auto *item = new tsl::elm::ListItem(label, g_tmp_convs[i].unread ? "NEW" : "");
                item->setClickListener([peerId, name](u64 keys) {
                    if (keys & HidNpadButton_A) {
                        tsl::changeTo<ThreadGui>(peerId, name);
                        return true;
                    }
                    return false;
                });
                m_list->addItem(item);
            }
        }

        addProfileRow();
        this->restoreFocus();
    }

    tsl::elm::OverlayFrame *m_frame = nullptr;
    SafeList               *m_list = nullptr;

    OpmsgStatus       m_lastStatus = {};
    OpmsgConversation m_lastConvs[OPMSG_MAX_CONVERSATIONS] = {};
    uint32_t          m_lastCount = 0;
    bool              m_lastSvcUp = false;
    bool              m_loadedOnce = false;
    bool              m_pendingOpenProfiles = false;
    u64               m_lastRefreshNs = 0;
};

/* ---- Overlay Entrypoint ---------------------------------------------------------------- */

class OpenPakMsgOverlay : public tsl::Overlay {
public:
    virtual void initServices() override {
        /* libtesla already holds an active sm session during initServices(). */
        Result rc = opmsgConnect(&g_opmsg);
        g_opmsg_ready = R_SUCCEEDED(rc) && opmsgIsConnected(&g_opmsg);
    }

    virtual void exitServices() override {
        disconnectOpmsg();
    }

    virtual void onShow() override {
        g_inbox_force_refresh = true;
        g_thread_force_refresh = true;
    }

    virtual std::unique_ptr<tsl::Gui> loadInitialGui() override {
        return initially<InboxGui>();
    }
};

} /* namespace */

int main(int argc, char **argv) {
    return tsl::loop<OpenPakMsgOverlay>(argc, argv);
}
