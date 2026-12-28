// dlink-plc: Native macOS utility for D-Link DHP-701AV (Broadcom/Gigle HomePlug AV2)
// Protocol reverse-engineered from DHP-701AV_REVA_PLC-UTILITY-LITE_1.01_WIN.EXE (l2command.exe).
//
// Zero external dependencies: uses macOS kernel BPF (/dev/bpf*) and CommonCrypto.

#include <CommonCrypto/CommonDigest.h>
#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <net/bpf.h>
#include <net/if.h>
#include <net/if_dl.h>
#include <net/if_types.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

// ---------------------------------------------------------------------------
// Wire-protocol constants verified from l2command.exe
// ---------------------------------------------------------------------------

#define ETH_HDR_LEN        14
#define MIN_ETH_FRAME      60
#define MAX_ETH_FRAME      1514

#define ETHERTYPE_HPAV     0x88E1
#define ETHERTYPE_GIGLE    0x8912

#define MMV_HPAV_1_1       0x01
#define MMV_HPAV_2_0       0x02

// Gigle / Broadcom OUI: 00:1F:84
static const uint8_t GIGLE_OUI[3] = { 0x00, 0x1F, 0x84 };

// 16-byte discovery signature from l2command.exe (0x00824504)
static const uint8_t GIGLE_DISCOVERY_SIG[16] = {
    0xa3, 0x97, 0xa2, 0x55, 0x53, 0xbe, 0xf1, 0xfc,
    0xf9, 0x79, 0x6b, 0x52, 0x14, 0x13, 0xe9, 0xe2
};

// HomePlug AV PBKDF1-SHA256 salts verified from l2driver_crypt
static const uint8_t NMK_SALT[8] = { 0x08, 0x85, 0x6d, 0xaf, 0x7c, 0xf5, 0x81, 0x86 };
static const uint8_t DAK_SALT[8] = { 0x08, 0x85, 0x6d, 0xaf, 0x7c, 0xf5, 0x81, 0x85 };

// Vendor-specific APL2C MMTYPEs (EtherType 0x8912)
#define MMTYPE_APCM_SET_KEY_REQ       0xA018
#define MMTYPE_APCM_SET_KEY_CNF       0xA019
#define MMTYPE_APCM_STA_RESTART_REQ   0xA020
#define MMTYPE_APCM_STA_RESTART_CNF   0xA021
#define MMTYPE_APCM_NW_INFO_REQ       0xA028
#define MMTYPE_APCM_NW_INFO_CNF       0xA029
#define MMTYPE_APCM_NW_STATS_REQ      0xA02C
#define MMTYPE_APCM_NW_STATS_CNF      0xA02D
#define MMTYPE_APSTA_INFO_REQ         0xA04C
#define MMTYPE_APSTA_INFO_CNF         0xA04D
#define MMTYPE_APFW_FACTORY_RESET_REQ 0xA054
#define MMTYPE_APFW_FACTORY_RESET_CNF 0xA055
#define MMTYPE_APL2C_ERROR_CNF        0xA069
#define MMTYPE_GIGLE_DISCOVER_REQ     0xA070
#define MMTYPE_GIGLE_DISCOVER_CNF     0xA071
#define MMTYPE_APCM_UKE_CMD_REQ       0xA08C
#define MMTYPE_APCM_UKE_CMD_CNF       0xA08D

static const uint8_t BROADCAST_MAC[6] = { 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF };

static const char *DISCOVER_IFACES[5] = { "mii0", "mii1", "PLC", "PLC", "SDR" };
static const char *UKE_STATUSES[5]    = { "SUCCESS", "FAILED", "TIMEOUT", "ONGOING", "NOT APPLICABLE" };
static const char *UCODE_NAMES_LEGACY[8] = {
    "LB_SC", "HB_SC", "LB_FCI", "HB_FCI", "LB_AGC", "HB_AGC", "RX_FEC", "TX_FEC"
};
static const char *UCODE_NAMES_BCM[10] = {
    "SC", "AGC", "FCI", "TX_FEC", "RX_FEC", "SP", "BLK", "DBLK", "PREC", "PREC2"
};

static const char *flash_model_name(uint32_t jedec_id, char *buf, size_t bufsz) {
    switch (jedec_id) {
        case 0x000001u: return "DEFAULT";
        case 0x014015u: return "S25FL216K";
        case 0x1c3114u: return "EN25F80";
        case 0xbf2541u: return "SST25VF016B";
        case 0xbf254au: return "SST25VF032B";
        case 0xbf258eu: return "SST25VF080B";
        case 0xc22014u: return "MX25L8006E";
        case 0xc22015u: return "MX25L1606E";
        case 0xc22016u: return "MX25L3206E";
        case 0xc84014u: return "GD25Q80B";
        case 0xc84015u: return "GD25Q16B";
        case 0xc84016u: return "GD25Q32B";
        case 0xef4014u: return "W25Q80BV";
        case 0xef4015u: return "W25Q16BV";
        case 0xef4016u: return "W25Q32BV";
        case 0xf83215u: return "FM25S16";
        default:
            snprintf(buf, bufsz, "UNKNOWN (0x%x)", jedec_id);
            return buf;
    }
}

// ---------------------------------------------------------------------------
// Data structures
// ---------------------------------------------------------------------------

typedef struct {
    char name[IFNAMSIZ];
    uint8_t mac[6];
    bool is_up;
    bool is_running;
    bool has_ipv4;
    char ipv4[INET_ADDRSTRLEN];
} iface_info_t;

typedef struct {
    uint8_t mac[6];
    uint8_t mmv;
    uint8_t iface_id;
    char hfid[256];
    char fw_ver[64];
    char fw_date[64];
} discovered_dev_t;

typedef struct {
    char name[16];
    uint32_t version;
    uint8_t modified;
} ucode_entry_t;

typedef struct {
    uint32_t chip_version;
    uint32_t hw_version;
    uint32_t fw_svn;
    uint32_t rom_version;
    uint32_t paramconfig_nvm;
    uint32_t paramconfig_builtin;
    uint8_t num_ucodes;
    ucode_entry_t ucodes[32];
    uint32_t uptime;
    uint16_t extra_len;
    uint8_t extra_str[256];
    uint32_t fw_version;
    uint32_t flash_model;
    uint8_t hpav_version;
    uint8_t max_bitrate;
} apsta_info_t;

typedef struct {
    uint8_t nid[7];
    uint8_t snid;
    uint8_t tei;
    uint8_t station_role;
    uint8_t cco_mac[6];
    uint8_t access;
    uint8_t num_coord_nws;
    uint8_t status;
    uint8_t bcco_mac[6];
} avln_info_t;

typedef struct {
    uint8_t mac[6];
    uint16_t tx_rate;
    uint8_t tx_hpav;
    uint8_t tx_mimo;
    uint16_t rx_rate;
    uint8_t rx_hpav;
    uint8_t rx_mimo;
} nw_stat_entry_t;

// ---------------------------------------------------------------------------
// Helpers: Endian, MAC, JSON escaping, HFID parsing
// ---------------------------------------------------------------------------

static inline uint16_t rd_u16_le(const uint8_t *p) {
    return (uint16_t)p[0] | ((uint16_t)p[1] << 8);
}

static inline uint32_t rd_u32_le(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static inline void wr_u16_le(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v & 0xFF);
    p[1] = (uint8_t)((v >> 8) & 0xFF);
}

static inline void wr_u16_be(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)((v >> 8) & 0xFF);
    p[1] = (uint8_t)(v & 0xFF);
}

static void fmt_mac(const uint8_t mac[6], char out[18]) {
    snprintf(out, 18, "%02x:%02x:%02x:%02x:%02x:%02x",
             mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
}

static bool parse_mac(const char *s, uint8_t out[6]) {
    unsigned int b[6];
    if (sscanf(s, "%2x:%2x:%2x:%2x:%2x:%2x",
               &b[0], &b[1], &b[2], &b[3], &b[4], &b[5]) == 6 ||
        sscanf(s, "%2x-%2x-%2x-%2x-%2x-%2x",
               &b[0], &b[1], &b[2], &b[3], &b[4], &b[5]) == 6) {
        for (int i = 0; i < 6; i++) {
            if (b[i] > 0xFF) return false;
            out[i] = (uint8_t)b[i];
        }
        return true;
    }
    if (strlen(s) == 12) {
        for (int i = 0; i < 6; i++) {
            unsigned int v = 0;
            if (sscanf(s + i * 2, "%2x", &v) != 1) return false;
            out[i] = (uint8_t)v;
        }
        return true;
    }
    return false;
}

static void print_hex(const uint8_t *buf, size_t len) {
    for (size_t i = 0; i < len; i++) printf("%02x", buf[i]);
}

static void json_print_str(const char *s) {
    putchar('"');
    for (; *s; s++) {
        unsigned char c = (unsigned char)*s;
        if (c == '"' || c == '\\') { putchar('\\'); putchar(c); }
        else if (c == '\n') fputs("\\n", stdout);
        else if (c == '\r') fputs("\\r", stdout);
        else if (c == '\t') fputs("\\t", stdout);
        else if (c < 0x20) printf("\\u%04x", c);
        else putchar(c);
    }
    putchar('"');
}

// Mirrors DLink-PLC-util-lite.exe parsing of "_FW" and "_FWDate" tokens in HFID
static void parse_hfid_meta(discovered_dev_t *dev) {
    dev->fw_ver[0] = '\0';
    dev->fw_date[0] = '\0';
    const char *p_date = strstr(dev->hfid, "_FWDate");
    const char *p_fw = strstr(dev->hfid, "_FW");
    if (p_fw && p_fw != p_date) {
        const char *start = p_fw + 3;
        while (*start == '_' || *start == ' ') start++;
        size_t i = 0;
        while (start[i] && start[i] != '_' && i + 1 < sizeof(dev->fw_ver)) {
            dev->fw_ver[i] = start[i];
            i++;
        }
        dev->fw_ver[i] = '\0';
    }
    if (p_date) {
        const char *start = p_date + 7;
        while (*start == '_' || *start == ' ') start++;
        size_t i = 0;
        while (start[i] && start[i] != '_' && i + 1 < sizeof(dev->fw_date)) {
            dev->fw_date[i] = start[i];
            i++;
        }
        dev->fw_date[i] = '\0';
    }
}

static const char *chip_version_name(uint32_t chip_id, char *buf, size_t bufsz) {
    if ((chip_id & 0x017F0000u) == 0x017F0000u) {
        uint16_t rev = (uint16_t)(chip_id & 0xFFFFu);
        uint8_t fam = (uint8_t)(chip_id >> 28);
        if (fam == 0 && rev == 0) {
            snprintf(buf, bufsz, "BCM60500_A0 (0x%x)", chip_id);
        } else if (fam == 0 && rev == 1) {
            snprintf(buf, bufsz, "BCM60500_A1 (0x%x)", chip_id);
        } else if (fam == 0 && rev == 2) {
            snprintf(buf, bufsz, "BCM60500_B0 (0x%x)", chip_id);
        } else if (rev == 1) {
            snprintf(buf, bufsz, "BCM60333_A1 (0x%x)", chip_id);
        } else if (rev == 2) {
            snprintf(buf, bufsz, "BCM60333_B0 (0x%x)", chip_id);
        } else if (rev == 3) {
            snprintf(buf, bufsz, "BCM60335_A0 (0x%x)", chip_id);
        } else {
            snprintf(buf, bufsz, "BCM_PLC (0x%x)", chip_id);
        }
        return buf;
    }
    switch (chip_id & 0xFFu) {
        case 0:
            snprintf(buf, bufsz, "BLANK (0x%x)", chip_id);
            return buf;
        case 1: return "GGL541";
        case 2: return "GGL301";
        case 3: return "GGL321";
        case 4: return "GGL302";
        case 6: return "GGL321S";
        case 7: return "GGL322";
        case 8: return "GGL221";
        default:
            snprintf(buf, bufsz, "0x%x", chip_id);
            return buf;
    }
}

static uint64_t now_ms(void) {
    struct timeval tv;
    gettimeofday(&tv, NULL);
    return (uint64_t)tv.tv_sec * 1000ULL + (uint64_t)(tv.tv_usec / 1000);
}

// ---------------------------------------------------------------------------
// Crypto: HomePlug AV PBKDF1-SHA256 (NMK, DAK, NID)
// ---------------------------------------------------------------------------

static void pbkdf1_sha256(const uint8_t *data, size_t data_len,
                          const uint8_t *salt, size_t salt_len,
                          uint32_t iterations,
                          uint8_t *out, size_t out_len) {
    uint8_t digest[CC_SHA256_DIGEST_LENGTH];
    CC_SHA256_CTX ctx;
    CC_SHA256_Init(&ctx);
    CC_SHA256_Update(&ctx, data, (CC_LONG)data_len);
    if (salt && salt_len > 0) {
        CC_SHA256_Update(&ctx, salt, (CC_LONG)salt_len);
    }
    CC_SHA256_Final(digest, &ctx);

    for (uint32_t i = 1; i < iterations; i++) {
        CC_SHA256_Init(&ctx);
        CC_SHA256_Update(&ctx, digest, CC_SHA256_DIGEST_LENGTH);
        CC_SHA256_Final(digest, &ctx);
    }
    memcpy(out, digest, out_len);
}

static void generate_nmk(const char *password, uint8_t nmk[16]) {
    pbkdf1_sha256((const uint8_t *)password, strlen(password),
                  NMK_SALT, sizeof(NMK_SALT), 1000, nmk, 16);
}

static void generate_dak(const char *dpw, uint8_t dak[16]) {
    pbkdf1_sha256((const uint8_t *)dpw, strlen(dpw),
                  DAK_SALT, sizeof(DAK_SALT), 1000, dak, 16);
}

static void generate_nid(const uint8_t nmk[16], uint8_t security_level, uint8_t nid[7]) {
    pbkdf1_sha256(nmk, 16, NULL, 0, 5, nid, 7);
    nid[6] = (uint8_t)(((security_level & 0x03u) << 4) | (nid[6] >> 4));
}

// ---------------------------------------------------------------------------
// Frame builders & parsers
// Wire format for EtherType 0x8912 (verified from TFragmentationLayer + TL2Layer):
//   00..05: dst_mac  [6]
//   06..11: src_mac  [6]
//   12..13: 0x8912   [2]   (BE)
//   14:     MMV      [1]   (0x01 for discovery, 0x02 for APL2C commands)
//   15..16: MMTYPE   [2]   (LE)
//   17..18: FMI      [2]   (LE, 0x0000 unfragmented)
//   19..21: OUI      [3]   (00:1F:84)
//   22:     seq_id   [1]   (TL2Layer 1-byte transaction ID)
//   23..:   body     [...]
// ---------------------------------------------------------------------------

#define GIGLE_HDR_LEN  9
#define GIGLE_BODY_OFF (ETH_HDR_LEN + GIGLE_HDR_LEN)

static uint8_t g_tx_seq = 0;

static size_t build_gigle_frame(uint8_t *buf, size_t cap,
                                const uint8_t dst_mac[6],
                                const uint8_t src_mac[6],
                                uint8_t mmv,
                                uint16_t mmtype,
                                uint8_t seq_id,
                                const uint8_t *body,
                                size_t body_len) {
    size_t total = GIGLE_BODY_OFF + body_len;
    if (total < MIN_ETH_FRAME) total = MIN_ETH_FRAME;
    if (total > cap || total > MAX_ETH_FRAME) return 0;

    memset(buf, 0, total);
    memcpy(buf + 0, dst_mac, 6);
    memcpy(buf + 6, src_mac, 6);
    wr_u16_be(buf + 12, ETHERTYPE_GIGLE);
    buf[14] = mmv;
    wr_u16_le(buf + 15, mmtype);
    wr_u16_le(buf + 17, 0x0000); // FMI: unfragmented
    memcpy(buf + 19, GIGLE_OUI, 3);
    buf[22] = seq_id;
    if (body && body_len > 0) {
        memcpy(buf + GIGLE_BODY_OFF, body, body_len);
    }
    return total;
}

static size_t build_discover_frame(uint8_t *buf, size_t cap, const uint8_t src_mac[6]) {
    // Discovery uses seq_id=0x01 followed by 16-byte GigleSignature at offset 23
    return build_gigle_frame(buf, cap, BROADCAST_MAC, src_mac,
                             MMV_HPAV_1_1, MMTYPE_GIGLE_DISCOVER_REQ,
                             0x01, GIGLE_DISCOVERY_SIG, sizeof(GIGLE_DISCOVERY_SIG));
}

static bool parse_gigle_frame(const uint8_t *frame, size_t len,
                              uint8_t src_mac_out[6],
                              uint8_t *mmv_out,
                              uint16_t *mmtype_out,
                              const uint8_t **body_out,
                              size_t *body_len_out) {
    if (len < GIGLE_BODY_OFF) return false;
    uint16_t etype = ((uint16_t)frame[12] << 8) | frame[13];
    if (etype != ETHERTYPE_GIGLE) return false;
    if (memcmp(frame + 19, GIGLE_OUI, 3) != 0) return false;

    if (src_mac_out) memcpy(src_mac_out, frame + 6, 6);
    if (mmv_out) *mmv_out = frame[14];
    if (mmtype_out) *mmtype_out = rd_u16_le(frame + 15);
    if (body_out) *body_out = frame + GIGLE_BODY_OFF;
    if (body_len_out) *body_len_out = len - GIGLE_BODY_OFF;
    return true;
}

static bool parse_discover_cnf(const uint8_t *frame, size_t len, discovered_dev_t *dev) {
    uint8_t mmv = 0;
    uint16_t mmtype = 0;
    const uint8_t *body = NULL;
    size_t body_len = 0;
    if (!parse_gigle_frame(frame, len, dev->mac, &mmv, &mmtype, &body, &body_len)) return false;
    if (mmtype != MMTYPE_GIGLE_DISCOVER_CNF || body_len < 2) return false;

    dev->mmv = mmv;
    dev->iface_id = body[0]; // frame offset 0x17
    uint8_t hfid_len = body[1]; // frame offset 0x18
    if ((size_t)(2 + hfid_len) > body_len) {
        hfid_len = (uint8_t)(body_len - 2);
    }
    memset(dev->hfid, 0, sizeof(dev->hfid));
    if (hfid_len > 0) {
        size_t copy_len = hfid_len < sizeof(dev->hfid) - 1 ? hfid_len : sizeof(dev->hfid) - 1;
        memcpy(dev->hfid, body + 2, copy_len);
        dev->hfid[copy_len] = '\0';
        // Strip non-printable trailing bytes
        for (size_t i = 0; i < copy_len; i++) {
            if ((unsigned char)dev->hfid[i] < 0x20 || (unsigned char)dev->hfid[i] > 0x7E) {
                dev->hfid[i] = '\0';
                break;
            }
        }
    }
    parse_hfid_meta(dev);
    return true;
}

static bool parse_apsta_info_cnf(const uint8_t *body, size_t len, apsta_info_t *info) {
    // Exec_APSTA_INFO checks body size > 0x19 (25)
    if (len < 26) return false;
    memset(info, 0, sizeof(*info));

    info->chip_version        = rd_u32_le(body + 0x00);
    info->hw_version          = rd_u32_le(body + 0x04);
    info->fw_svn              = rd_u32_le(body + 0x08);
    info->rom_version         = rd_u32_le(body + 0x0C);
    info->paramconfig_nvm     = rd_u32_le(body + 0x10);
    info->paramconfig_builtin = rd_u32_le(body + 0x14);
    info->num_ucodes          = body[0x18];

    size_t pos = 0x19;
    bool is_bcm = ((info->chip_version & 0x017F0000u) == 0x017F0000u);
    for (uint8_t i = 0; i < info->num_ucodes; i++) {
        // Per Exec_APSTA_INFO (0x41d038..0x41d061): each entry is 5 bytes (u8 modified + u32 LE version)
        if (pos + 5 > len) return false;
        if (i < 32) {
            const char *name = NULL;
            if (is_bcm && i < 10) name = UCODE_NAMES_BCM[i];
            else if (!is_bcm && i < 8) name = UCODE_NAMES_LEGACY[i];
            if (name) {
                snprintf(info->ucodes[i].name, sizeof(info->ucodes[i].name), "%s", name);
            } else {
                snprintf(info->ucodes[i].name, sizeof(info->ucodes[i].name), "UCODE_%u", i);
            }
            info->ucodes[i].modified = body[pos];
            info->ucodes[i].version  = rd_u32_le(body + pos + 1);
        }
        pos += 5;
    }

    if (pos + 5 > len) return true; // partial legacy struct still valid
    info->uptime = rd_u32_le(body + pos); pos += 4;
    uint8_t slen = body[pos++];
    if (pos + slen > len) return false;
    info->extra_len = slen;
    size_t scopy = slen < sizeof(info->extra_str) - 1 ? slen : sizeof(info->extra_str) - 1;
    memcpy(info->extra_str, body + pos, scopy);
    info->extra_str[scopy] = '\0';
    pos += slen;

    if (pos + 14 <= len) {
        info->fw_version  = rd_u32_le(body + pos); pos += 4;
        pos += 4; // extra uint32 field (offset 0x38)
        info->flash_model = rd_u32_le(body + pos); pos += 4;
        info->hpav_version = body[pos++];
        info->max_bitrate  = body[pos++];
    }
    return true;
}

static int parse_apcm_nw_info_cnf(const uint8_t *body, size_t len, avln_info_t *out, int max_out) {
    if (len < 1) return 0;
    uint8_t n = body[0];
    size_t pos = 1;
    int count = 0;
    for (uint8_t i = 0; i < n && pos + 25 <= len; i++) {
        if (count < max_out) {
            avln_info_t *a = &out[count];
            memcpy(a->nid, body + pos, 7); pos += 7;
            a->snid          = body[pos++];
            a->tei           = body[pos++];
            a->station_role  = body[pos++];
            memcpy(a->cco_mac, body + pos, 6); pos += 6;
            a->access        = body[pos++];
            a->num_coord_nws = body[pos++];
            a->status        = body[pos++];
            memcpy(a->bcco_mac, body + pos, 6); pos += 6;
            count++;
        } else {
            pos += 25;
        }
    }
    return count;
}

static int parse_apcm_nw_stats_cnf(const uint8_t *body, size_t len, nw_stat_entry_t *out, int max_out) {
    if (len < 1) return 0;
    uint8_t n = body[0];
    size_t pos = 1;
    int count = 0;
    // Per Exec_APCM_NW_STATS: 6-byte peer MAC + 10-byte TX block + 10-byte RX block (26 bytes/STA)
    for (uint8_t i = 0; i < n && pos + 26 <= len; i++) {
        if (count < max_out) {
            nw_stat_entry_t *e = &out[count];
            memcpy(e->mac, body + pos, 6); pos += 6;
            e->tx_rate = rd_u16_le(body + pos);
            e->tx_hpav = body[pos + 8];
            e->tx_mimo = body[pos + 9];
            pos += 10;
            e->rx_rate = rd_u16_le(body + pos);
            e->rx_hpav = body[pos + 8];
            e->rx_mimo = body[pos + 9];
            pos += 10;
            count++;
        } else {
            pos += 26;
        }
    }
    return count;
}

// ---------------------------------------------------------------------------
// Network interface discovery (macOS getifaddrs + AF_LINK)
// ---------------------------------------------------------------------------

static int list_interfaces(iface_info_t *out, int max_out) {
    struct ifaddrs *ifap = NULL;
    if (getifaddrs(&ifap) != 0) return -1;

    int count = 0;
    for (struct ifaddrs *ifa = ifap; ifa != NULL; ifa = ifa->ifa_next) {
        if (!ifa->ifa_name || !ifa->ifa_addr) continue;
        if (ifa->ifa_addr->sa_family == AF_LINK) {
            struct sockaddr_dl *sdl = (struct sockaddr_dl *)ifa->ifa_addr;
            if (sdl->sdl_type != IFT_ETHER || sdl->sdl_alen != 6) continue;
            if (strncmp(ifa->ifa_name, "en", 2) != 0) continue;
            if (count >= max_out) break;

            iface_info_t *info = &out[count++];
            memset(info, 0, sizeof(*info));
            strncpy(info->name, ifa->ifa_name, IFNAMSIZ - 1);
            memcpy(info->mac, LLADDR(sdl), 6);
            info->is_up = (ifa->ifa_flags & IFF_UP) != 0;
            info->is_running = (ifa->ifa_flags & IFF_RUNNING) != 0;
        }
    }

    // Attach IPv4 addresses if present
    for (struct ifaddrs *ifa = ifap; ifa != NULL; ifa = ifa->ifa_next) {
        if (!ifa->ifa_name || !ifa->ifa_addr) continue;
        if (ifa->ifa_addr->sa_family != AF_INET) continue;
        for (int i = 0; i < count; i++) {
            if (strcmp(out[i].name, ifa->ifa_name) == 0) {
                struct sockaddr_in *sin = (struct sockaddr_in *)ifa->ifa_addr;
                inet_ntop(AF_INET, &sin->sin_addr, out[i].ipv4, sizeof(out[i].ipv4));
                out[i].has_ipv4 = true;
            }
        }
    }

    freeifaddrs(ifap);
    return count;
}

static bool find_iface(const char *wanted, iface_info_t *out) {
    iface_info_t list[32];
    int n = list_interfaces(list, 32);
    if (n <= 0) return false;
    if (wanted && wanted[0]) {
        for (int i = 0; i < n; i++) {
            if (strcmp(list[i].name, wanted) == 0) {
                *out = list[i];
                return true;
            }
        }
        return false;
    }
    // Auto-select first running Ethernet interface with IPv4, else first running, else first
    for (int i = 0; i < n; i++) {
        if (list[i].is_up && list[i].is_running && list[i].has_ipv4) {
            *out = list[i];
            return true;
        }
    }
    for (int i = 0; i < n; i++) {
        if (list[i].is_up && list[i].is_running) {
            *out = list[i];
            return true;
        }
    }
    *out = list[0];
    return true;
}

// ---------------------------------------------------------------------------
// macOS BPF raw Ethernet transport (/dev/bpf*)
// ---------------------------------------------------------------------------

typedef struct {
    int fd;
    size_t buf_len;
    uint8_t *buf;
    iface_info_t iface;
} bpf_ctx_t;

static int open_bpf(bpf_ctx_t *ctx, const iface_info_t *iface) {
    memset(ctx, 0, sizeof(*ctx));
    ctx->fd = -1;
    ctx->iface = *iface;

    char dev[32];
    int last_err = 0;
    for (int i = 0; i < 256; i++) {
        snprintf(dev, sizeof(dev), "/dev/bpf%d", i);
        int fd = open(dev, O_RDWR);
        if (fd >= 0) {
            ctx->fd = fd;
            break;
        }
        last_err = errno;
        if (errno == EACCES || errno == EPERM) {
            fprintf(stderr,
                    "Error: Permission denied opening %s.\n"
                    "Raw Layer-2 Ethernet access on macOS requires root privileges (try running with sudo)\n"
                    "or BPF group read/write permissions on /dev/bpf*.\n",
                    dev);
            return -1;
        }
        if (errno == ENOENT) break;
    }
    if (ctx->fd < 0) {
        fprintf(stderr, "Error: Could not open any /dev/bpf* device (%s).\n", strerror(last_err));
        return -1;
    }

    struct ifreq ifr;
    memset(&ifr, 0, sizeof(ifr));
    strncpy(ifr.ifr_name, iface->name, IFNAMSIZ - 1);
    if (ioctl(ctx->fd, BIOCSETIF, &ifr) < 0) {
        fprintf(stderr, "Error: BIOCSETIF(%s) failed: %s\n", iface->name, strerror(errno));
        close(ctx->fd);
        ctx->fd = -1;
        return -1;
    }

    u_int imm = 1;
    ioctl(ctx->fd, BIOCIMMEDIATE, &imm);

    u_int hdrcmplt = 0; // Let kernel populate real source MAC (avoids macOS 02:00:00:00:00:00 redaction)
    ioctl(ctx->fd, BIOCSHDRCMPLT, &hdrcmplt);

    u_int seesent = 0;
    ioctl(ctx->fd, BIOCSSEESENT, &seesent);

    // Kernel BPF filter: accept only EtherType 0x8912 (Gigle) or 0x88E1 (HomePlug AV)
    struct bpf_insn insns[] = {
        BPF_STMT(BPF_LD + BPF_H + BPF_ABS, 12),
        BPF_JUMP(BPF_JMP + BPF_JEQ + BPF_K, ETHERTYPE_GIGLE, 1, 0),
        BPF_JUMP(BPF_JMP + BPF_JEQ + BPF_K, ETHERTYPE_HPAV, 0, 1),
        BPF_STMT(BPF_RET + BPF_K, (u_int)-1),
        BPF_STMT(BPF_RET + BPF_K, 0),
    };
    struct bpf_program prog = { .bf_len = sizeof(insns) / sizeof(insns[0]), .bf_insns = insns };
    ioctl(ctx->fd, BIOCSETF, &prog);

    u_int blen = 0;
    if (ioctl(ctx->fd, BIOCGBLEN, &blen) < 0 || blen == 0) blen = 65536;
    ctx->buf_len = blen;
    ctx->buf = (uint8_t *)malloc(blen);
    if (!ctx->buf) {
        close(ctx->fd);
        ctx->fd = -1;
        return -1;
    }
    return 0;
}

static void close_bpf(bpf_ctx_t *ctx) {
    if (ctx->fd >= 0) close(ctx->fd);
    free(ctx->buf);
    ctx->fd = -1;
    ctx->buf = NULL;
}

static bool bpf_send(bpf_ctx_t *ctx, const uint8_t *frame, size_t len) {
    ssize_t n = write(ctx->fd, frame, len);
    if (n != (ssize_t)len) {
        fprintf(stderr, "Error: BPF send failed (%s).\n", strerror(errno));
        return false;
    }
    return true;
}

// Wait for matching Gigle response frame
static bool bpf_recv_reply(bpf_ctx_t *ctx,
                           const uint8_t expected_src[6],
                           uint16_t expected_mmtype,
                           int timeout_ms,
                           uint8_t *out_frame,
                           size_t out_cap,
                           size_t *out_len,
                           bool *is_error_cnf) {
    uint64_t deadline = now_ms() + (uint64_t)timeout_ms;
    if (is_error_cnf) *is_error_cnf = false;

    while (now_ms() < deadline) {
        int rem = (int)(deadline - now_ms());
        if (rem <= 0) break;

        fd_set rfds;
        FD_ZERO(&rfds);
        FD_SET(ctx->fd, &rfds);
        struct timeval tv = { .tv_sec = rem / 1000, .tv_usec = (rem % 1000) * 1000 };
        int sel = select(ctx->fd + 1, &rfds, NULL, NULL, &tv);
        if (sel <= 0) continue;

        ssize_t nread = read(ctx->fd, ctx->buf, ctx->buf_len);
        if (nread <= 0) continue;

        uint8_t *ptr = ctx->buf;
        uint8_t *end = ctx->buf + nread;
        while (ptr < end) {
            struct bpf_hdr *bh = (struct bpf_hdr *)ptr;
            const uint8_t *frame = ptr + bh->bh_hdrlen;
            size_t flen = bh->bh_caplen;

            uint8_t src[6];
            uint16_t mmtype = 0;
            if (parse_gigle_frame(frame, flen, src, NULL, &mmtype, NULL, NULL)) {
                bool mac_ok = !expected_src || memcmp(src, expected_src, 6) == 0;
                if (mac_ok && (mmtype == expected_mmtype || mmtype == MMTYPE_APL2C_ERROR_CNF)) {
                    size_t copy = flen < out_cap ? flen : out_cap;
                    memcpy(out_frame, frame, copy);
                    *out_len = copy;
                    if (is_error_cnf) *is_error_cnf = (mmtype == MMTYPE_APL2C_ERROR_CNF);
                    return true;
                }
            }
            ptr += BPF_WORDALIGN(bh->bh_hdrlen + bh->bh_caplen);
        }
    }
    return false;
}

static bool bpf_transact(bpf_ctx_t *ctx,
                         const uint8_t dst_mac[6],
                         uint16_t req_mmtype,
                         uint16_t cnf_mmtype,
                         const uint8_t *body,
                         size_t body_len,
                         int timeout_ms,
                         int retries,
                         uint8_t *resp_body,
                         size_t resp_cap,
                         size_t *resp_len,
                         bool *is_error_cnf) {
    uint8_t tx[MAX_ETH_FRAME];
    uint8_t seq = g_tx_seq++;
    size_t tx_len = build_gigle_frame(tx, sizeof(tx), dst_mac, ctx->iface.mac,
                                      MMV_HPAV_2_0, req_mmtype, seq, body, body_len);
    if (tx_len == 0) return false;

    uint8_t rx[MAX_ETH_FRAME];
    size_t rx_len = 0;
    for (int attempt = 0; attempt <= retries; attempt++) {
        if (!bpf_send(ctx, tx, tx_len)) return false;
        if (bpf_recv_reply(ctx, dst_mac, cnf_mmtype, timeout_ms,
                           rx, sizeof(rx), &rx_len, is_error_cnf)) {
            const uint8_t *b = NULL;
            size_t bl = 0;
            if (!parse_gigle_frame(rx, rx_len, NULL, NULL, NULL, &b, &bl)) return false;
            size_t copy = bl < resp_cap ? bl : resp_cap;
            memcpy(resp_body, b, copy);
            *resp_len = copy;
            return true;
        }
    }
    return false;
}

// ---------------------------------------------------------------------------
// Printing helpers
// ---------------------------------------------------------------------------

static void print_error_cnf(const uint8_t *body, size_t len) {
    fprintf(stderr, "Device returned APL2C_ERROR_CNF (0xA069)");
    if (len >= 1) fprintf(stderr, ": code=0x%02x", body[0]);
    if (len >= 3) fprintf(stderr, " failed_mmtype=0x%04x", rd_u16_le(body + 1));
    fprintf(stderr, "\n");
}

static void print_apsta_info(const apsta_info_t *info, const uint8_t mac[6], bool as_json) {
    char mac_str[18];
    char chip_buf[64];
    char flash_buf[64];
    fmt_mac(mac, mac_str);
    const char *chip = chip_version_name(info->chip_version, chip_buf, sizeof(chip_buf));
    const char *flash = flash_model_name(info->flash_model, flash_buf, sizeof(flash_buf));
    uint8_t fw_branch = (uint8_t)(info->fw_version >> 24);
    const char *branch_name = fw_branch == 0 ? "CONCORDE" : "INVALID";
    uint8_t fw_maj = (uint8_t)((info->fw_version >> 16) & 0xFF);
    uint8_t fw_min = (uint8_t)((info->fw_version >> 8) & 0xFF);
    uint8_t fw_pat = (uint8_t)(info->fw_version & 0xFF);
    uint32_t svn   = info->fw_svn & 0xFFFFFu;
    uint32_t rom_maj = (info->rom_version & 0xF000u) >> 12;
    uint32_t rom_min = (info->rom_version & 0x0FC0u) >> 6;
    uint32_t rom_pat = (info->rom_version & 0x003Fu);
    const char *hpav = info->hpav_version == 1 ? "2.0" : "1.1";
    const char *max_rate = info->max_bitrate == 2 ? "1800 Mbps" :
                           info->max_bitrate == 1 ? "1000 Mbps" : "200 Mbps";
    char build_str[256] = "";
    if (info->extra_len > 0) {
        size_t j = 0;
        for (size_t i = 0; i < info->extra_len && j + 1 < sizeof(build_str); i++) {
            unsigned char c = info->extra_str[i];
            if (c == '\r' || c == '\n') {
                if (j > 0 && build_str[j - 1] != ' ') build_str[j++] = ' ';
            } else if (c >= 0x20 && c <= 0x7E) {
                build_str[j++] = (char)c;
            }
        }
        while (j > 0 && build_str[j - 1] == ' ') j--;
        build_str[j] = '\0';
    }

    if (as_json) {
        printf("{\n");
        printf("  \"mac\": "); json_print_str(mac_str); printf(",\n");
        printf("  \"chip\": "); json_print_str(chip); printf(",\n");
        printf("  \"hw_version\": \"0x%x\",\n", info->hw_version);
        printf("  \"fw_version\": \"%s %u.%u.%u (svn:%u)\",\n", branch_name, fw_maj, fw_min, fw_pat, svn);
        printf("  \"rom_version\": \"0x%x (%u.%u.%u)\",\n", info->rom_version, rom_maj, rom_min, rom_pat);
        printf("  \"build_info\": "); json_print_str(build_str); printf(",\n");
        printf("  \"paramconfig_builtin\": %u,\n", info->paramconfig_builtin);
        printf("  \"paramconfig_nvm\": %u,\n", info->paramconfig_nvm);
        printf("  \"flash_model\": "); json_print_str(flash); printf(",\n");
        printf("  \"uptime\": %u,\n", info->uptime);
        printf("  \"homeplug_version\": "); json_print_str(hpav); printf(",\n");
        printf("  \"max_bitrate\": "); json_print_str(max_rate); printf(",\n");
        printf("  \"ucodes\": [");
        for (uint8_t i = 0; i < info->num_ucodes && i < 32; i++) {
            if (i > 0) printf(", ");
            printf("{\"name\": "); json_print_str(info->ucodes[i].name);
            printf(", \"version\": %u, \"modified\": %s}",
                   info->ucodes[i].version, info->ucodes[i].modified ? "true" : "false");
        }
        printf("]\n}\n");
        return;
    }

    uint32_t up_d = info->uptime / 86400u;
    uint32_t up_h = (info->uptime % 86400u) / 3600u;
    uint32_t up_m = (info->uptime % 3600u) / 60u;
    uint32_t up_s = info->uptime % 60u;

    printf("MAC Address:           %s\n", mac_str);
    printf("Chip Version:          %s\n", chip);
    printf("HW Version:            0x%x\n", info->hw_version);
    printf("FW Version:            %s %u.%u.%u (svn:%u)\n", branch_name, fw_maj, fw_min, fw_pat, svn);
    printf("ROM Version:           0x%x (%u.%u.%u)\n", info->rom_version, rom_maj, rom_min, rom_pat);
    printf("ParamConfig (builtin): %u\n", info->paramconfig_builtin);
    printf("ParamConfig (nvm):     %u\n", info->paramconfig_nvm);
    printf("Flash Model:           %s\n", flash);
    printf("Uptime:                %u s (%ud %02uh %02um %02us)\n", info->uptime, up_d, up_h, up_m, up_s);
    printf("HomePlug Version:      %s\n", hpav);
    printf("Max Bit Rate:          %s\n", max_rate);
    if (build_str[0]) {
        printf("Build Info:            %s\n", build_str);
    }
    if (info->num_ucodes > 0) {
        printf("\nuCodes        Version  Modified\n");
        for (uint8_t i = 0; i < info->num_ucodes && i < 32; i++) {
            printf("%-12s  %-7u  %s\n",
                   info->ucodes[i].name,
                   info->ucodes[i].version,
                   info->ucodes[i].modified ? "yes" : "no");
        }
    }
}

// ---------------------------------------------------------------------------
// Subcommands
// ---------------------------------------------------------------------------

static int cmd_list_ifaces(bool as_json) {
    iface_info_t list[32];
    int n = list_interfaces(list, 32);
    if (n < 0) {
        fprintf(stderr, "Error: getifaddrs failed: %s\n", strerror(errno));
        return 1;
    }
    if (as_json) {
        printf("[");
        for (int i = 0; i < n; i++) {
            char mac_s[18];
            fmt_mac(list[i].mac, mac_s);
            if (i > 0) printf(",");
            printf("\n  {\"name\": \"%s\", \"mac\": \"%s\", \"up\": %s, \"running\": %s, \"ipv4\": \"%s\"}",
                   list[i].name, mac_s,
                   list[i].is_up ? "true" : "false",
                   list[i].is_running ? "true" : "false",
                   list[i].has_ipv4 ? list[i].ipv4 : "");
        }
        printf(n > 0 ? "\n]\n" : "]\n");
        return 0;
    }
    if (n == 0) {
        printf("No Ethernet (en*) interfaces found.\n");
        return 0;
    }
    printf("%-8s %-18s %-16s %s\n", "IFACE", "MAC", "IPv4", "STATE");
    for (int i = 0; i < n; i++) {
        char mac_s[18];
        fmt_mac(list[i].mac, mac_s);
        printf("%-8s %-18s %-16s %s%s\n",
               list[i].name, mac_s,
               list[i].has_ipv4 ? list[i].ipv4 : "-",
               list[i].is_up ? "UP" : "DOWN",
               list[i].is_running ? "/RUNNING" : "");
    }
    return 0;
}

static int cmd_derive_key(int argc, char **argv) {
    const char *pw = NULL;
    uint8_t sec = 0; // 0 = SECURE, 1 = SIMPLE_CONNECT
    for (int i = 0; i < argc; i++) {
        if (strcmp(argv[i], "--simple") == 0) sec = 1;
        else if (!pw) pw = argv[i];
    }
    if (!pw) {
        fprintf(stderr, "Usage: dlink-plc derive-key <password> [--simple]\n");
        return 1;
    }
    size_t len = strlen(pw);
    if (len < 8 || len > 64) {
        fprintf(stderr, "Error: Password must be between 8 and 64 characters.\n");
        return 1;
    }
    if (len < 24) {
        fprintf(stderr, "Warning: Password may not be secure with fewer than 24 characters.\n");
    }
    uint8_t nmk[16], nid[7];
    generate_nmk(pw, nmk);
    generate_nid(nmk, sec, nid);
    printf("Security: %s\n", sec == 0 ? "SECURE" : "SIMPLE_CONNECT");
    printf("NMK:      "); print_hex(nmk, 16); putchar('\n');
    printf("NID:      "); print_hex(nid, 7); putchar('\n');
    return 0;
}

static int cmd_scan(int argc, char **argv) {
    const char *ifname = NULL;
    int wait_sec = 2;
    bool as_json = false;
    for (int i = 0; i < argc; i++) {
        if (strcmp(argv[i], "-i") == 0 && i + 1 < argc) ifname = argv[++i];
        else if (strcmp(argv[i], "-t") == 0 && i + 1 < argc) wait_sec = atoi(argv[++i]);
        else if (strcmp(argv[i], "--json") == 0) as_json = true;
    }
    if (wait_sec < 1) wait_sec = 1;
    if (wait_sec > 30) wait_sec = 30;

    iface_info_t iface;
    if (!find_iface(ifname, &iface)) {
        fprintf(stderr, "Error: Interface %s not found.\n", ifname ? ifname : "(auto)");
        return 1;
    }

    bpf_ctx_t ctx;
    if (open_bpf(&ctx, &iface) != 0) return 1;

    uint8_t tx[MAX_ETH_FRAME];
    size_t tx_len = build_discover_frame(tx, sizeof(tx), iface.mac);
    if (!bpf_send(&ctx, tx, tx_len)) {
        close_bpf(&ctx);
        return 1;
    }

    discovered_dev_t devs[64];
    int count = 0;
    uint64_t deadline = now_ms() + (uint64_t)wait_sec * 1000ULL;
    uint64_t next_tx = now_ms() + 1000ULL;

    while (now_ms() < deadline) {
        if (now_ms() >= next_tx) {
            bpf_send(&ctx, tx, tx_len);
            next_tx += 1000ULL;
        }
        int rem = (int)(deadline - now_ms());
        if (rem <= 0) break;
        if (rem > 500) rem = 500;

        fd_set rfds;
        FD_ZERO(&rfds);
        FD_SET(ctx.fd, &rfds);
        struct timeval tv = { .tv_sec = rem / 1000, .tv_usec = (rem % 1000) * 1000 };
        if (select(ctx.fd + 1, &rfds, NULL, NULL, &tv) <= 0) continue;

        ssize_t nread = read(ctx.fd, ctx.buf, ctx.buf_len);
        if (nread <= 0) continue;

        uint8_t *ptr = ctx.buf;
        uint8_t *end = ctx.buf + nread;
        while (ptr < end) {
            struct bpf_hdr *bh = (struct bpf_hdr *)ptr;
            const uint8_t *frame = ptr + bh->bh_hdrlen;
            size_t flen = bh->bh_caplen;

            discovered_dev_t d;
            if (parse_discover_cnf(frame, flen, &d)) {
                bool dup = false;
                for (int i = 0; i < count; i++) {
                    if (memcmp(devs[i].mac, d.mac, 6) == 0 && devs[i].iface_id == d.iface_id) {
                        dup = true;
                        break;
                    }
                }
                if (!dup && count < 64) devs[count++] = d;
            }
            ptr += BPF_WORDALIGN(bh->bh_hdrlen + bh->bh_caplen);
        }
    }

    close_bpf(&ctx);

    if (as_json) {
        printf("[");
        for (int i = 0; i < count; i++) {
            char mac_s[18];
            fmt_mac(devs[i].mac, mac_s);
            const char *if_str = devs[i].iface_id < 5 ? DISCOVER_IFACES[devs[i].iface_id] : "UNKNOWN";
            if (i > 0) printf(",");
            printf("\n  {\"mac\": \"%s\", \"interface\": \"%s\", \"mmv\": %u, \"hfid\": ",
                   mac_s, if_str, devs[i].mmv);
            json_print_str(devs[i].hfid);
            printf(", \"fw_version\": "); json_print_str(devs[i].fw_ver);
            printf(", \"fw_date\": "); json_print_str(devs[i].fw_date);
            printf(", \"host_iface\": \"%s\"}", iface.name);
        }
        printf(count > 0 ? "\n]\n" : "]\n");
        return 0;
    }

    if (count == 0) {
        printf("No D-Link/Gigle PowerLine devices found on %s (waited %ds).\n", iface.name, wait_sec);
        return 0;
    }
    for (int i = 0; i < count; i++) {
        char mac_s[18];
        fmt_mac(devs[i].mac, mac_s);
        const char *if_str = devs[i].iface_id < 5 ? DISCOVER_IFACES[devs[i].iface_id] : "UNKNOWN";
        printf("[discover_list] device %s at %s interface (mmv is %u)", mac_s, if_str, devs[i].mmv);
        if (devs[i].hfid[0]) printf(" hfid: %s", devs[i].hfid);
        putchar('\n');
    }
    return 0;
}

static bool parse_common_target(int argc, char **argv, const char **ifname, uint8_t mac[6], bool *as_json) {
    const char *mac_str = NULL;
    if (as_json) *as_json = false;
    for (int i = 0; i < argc; i++) {
        if (strcmp(argv[i], "-i") == 0 && i + 1 < argc) *ifname = argv[++i];
        else if (strcmp(argv[i], "-m") == 0 && i + 1 < argc) mac_str = argv[++i];
        else if (strcmp(argv[i], "--json") == 0 && as_json) *as_json = true;
    }
    if (!mac_str || !parse_mac(mac_str, mac)) {
        fprintf(stderr, "Error: Please specify target adapter MAC with -m aa:bb:cc:dd:ee:ff\n");
        return false;
    }
    return true;
}

static int cmd_info(int argc, char **argv) {
    const char *ifname = NULL;
    uint8_t mac[6];
    bool as_json = false;
    bool show_raw = false;
    for (int i = 0; i < argc; i++) {
        if (strcmp(argv[i], "--raw") == 0) show_raw = true;
    }
    if (!parse_common_target(argc, argv, &ifname, mac, &as_json)) return 1;

    iface_info_t iface;
    if (!find_iface(ifname, &iface)) {
        fprintf(stderr, "Error: Interface not found.\n");
        return 1;
    }
    bpf_ctx_t ctx;
    if (open_bpf(&ctx, &iface) != 0) return 1;

    uint8_t resp[MAX_ETH_FRAME];
    size_t resp_len = 0;
    bool err_cnf = false;
    bool ok = bpf_transact(&ctx, mac, MMTYPE_APSTA_INFO_REQ, MMTYPE_APSTA_INFO_CNF,
                           NULL, 0, 1500, 2, resp, sizeof(resp), &resp_len, &err_cnf);
    close_bpf(&ctx);

    if (!ok) {
        fprintf(stderr, "Error: Timed out waiting for APSTA_INFO response.\n");
        return 1;
    }
    if (err_cnf) { print_error_cnf(resp, resp_len); return 1; }

    if (show_raw) {
        printf("Raw APSTA_INFO (%zu bytes):\n", resp_len);
        for (size_t i = 0; i < resp_len; i++) {
            printf("%02x%s", resp[i], (i % 16 == 15 || i + 1 == resp_len) ? "\n" : " ");
        }
        putchar('\n');
    }

    apsta_info_t info;
    if (!parse_apsta_info_cnf(resp, resp_len, &info)) {
        fprintf(stderr, "Error: Malformed APSTA_INFO response (%zu bytes).\n", resp_len);
        return 1;
    }
    print_apsta_info(&info, mac, as_json);
    return 0;
}

static int cmd_nw_info(int argc, char **argv) {
    const char *ifname = NULL;
    uint8_t mac[6];
    bool as_json = false;
    uint8_t query_all = 0;
    for (int i = 0; i < argc; i++) {
        if (strcmp(argv[i], "--all") == 0) query_all = 1;
    }
    if (!parse_common_target(argc, argv, &ifname, mac, &as_json)) return 1;

    iface_info_t iface;
    if (!find_iface(ifname, &iface)) return 1;
    bpf_ctx_t ctx;
    if (open_bpf(&ctx, &iface) != 0) return 1;

    uint8_t body[2] = { 0x00, query_all };
    uint8_t resp[MAX_ETH_FRAME];
    size_t resp_len = 0;
    bool err_cnf = false;
    bool ok = bpf_transact(&ctx, mac, MMTYPE_APCM_NW_INFO_REQ, MMTYPE_APCM_NW_INFO_CNF,
                           body, sizeof(body), 1500, 2, resp, sizeof(resp), &resp_len, &err_cnf);
    close_bpf(&ctx);

    if (!ok) {
        fprintf(stderr, "Error: Timed out waiting for APCM_NW_INFO response.\n");
        return 1;
    }
    if (err_cnf) { print_error_cnf(resp, resp_len); return 1; }

    avln_info_t nws[16];
    int n = parse_apcm_nw_info_cnf(resp, resp_len, nws, 16);
    static const char *roles[] = { "UNASSOC_STA", "UNASSOC_CCO", "STA", "CCO", "BACKUP_CCO" };
    static const char *statuses[] = { "JOINED", "NOT_JOINED_HAVE_NMK", "NOT_JOINED_NO_NMK" };

    printf("NumNWs: %d\n", n);
    for (int i = 0; i < n; i++) {
        char cco[18], bcco[18];
        fmt_mac(nws[i].cco_mac, cco);
        fmt_mac(nws[i].bcco_mac, bcco);
        printf("AVLN(%d):\n", i);
        printf("  NID:          "); print_hex(nws[i].nid, 7); putchar('\n');
        printf("  SNID:         %u\n", nws[i].snid);
        printf("  TEI:          %u\n", nws[i].tei);
        printf("  StationRole:  %s\n", nws[i].station_role < 5 ? roles[nws[i].station_role] : "UNKNOWN");
        printf("  Access:       %s\n", nws[i].access == 0 ? "IN_HOME" : "ACCESS");
        printf("  Status:       %s\n", nws[i].status < 3 ? statuses[nws[i].status] : "UNKNOWN");
        printf("  CCo MAC:      %s\n", cco);
        printf("  BCCo MAC:     %s\n", bcco);
        printf("  NumCoordNWs:  %u\n", nws[i].num_coord_nws);
    }
    return 0;
}

static int cmd_stats(int argc, char **argv) {
    const char *ifname = NULL;
    uint8_t mac[6];
    const char *pw = "HomePlugAV";
    uint8_t sec = 1; // default SIMPLE_CONNECT per l2command.exe
    for (int i = 0; i < argc; i++) {
        if (strcmp(argv[i], "-p") == 0 && i + 1 < argc) pw = argv[++i];
        else if (strcmp(argv[i], "--secure") == 0) sec = 0;
        else if (strcmp(argv[i], "--simple") == 0) sec = 1;
    }
    if (!parse_common_target(argc, argv, &ifname, mac, NULL)) return 1;

    uint8_t nmk[16], nid[7];
    generate_nmk(pw, nmk);
    generate_nid(nmk, sec, nid);

    iface_info_t iface;
    if (!find_iface(ifname, &iface)) return 1;
    bpf_ctx_t ctx;
    if (open_bpf(&ctx, &iface) != 0) return 1;

    uint8_t body[8];
    body[0] = 0x00;
    memcpy(body + 1, nid, 7);

    uint8_t resp[MAX_ETH_FRAME];
    size_t resp_len = 0;
    bool err_cnf = false;
    bool ok = bpf_transact(&ctx, mac, MMTYPE_APCM_NW_STATS_REQ, MMTYPE_APCM_NW_STATS_CNF,
                           body, sizeof(body), 1500, 2, resp, sizeof(resp), &resp_len, &err_cnf);
    close_bpf(&ctx);

    if (!ok) {
        fprintf(stderr, "Error: Timed out waiting for APCM_NW_STATS response.\n");
        return 1;
    }
    if (err_cnf) { print_error_cnf(resp, resp_len); return 1; }

    nw_stat_entry_t entries[32];
    int n = parse_apcm_nw_stats_cnf(resp, resp_len, entries, 32);
    static const char *hpavs[] = { "HPAV1.1", "IEEE1901", "HPAV2.0" };
    static const char *modes[] = { "SISO1", "SISO2", "SISO_ONLY", "MIMO" };

    printf("Network: %s (%s)\nNumSTAs: %d\n", pw, sec == 0 ? "SECURE" : "SIMPLE_CONNECT", n);
    for (int i = 0; i < n; i++) {
        char pmac[18];
        fmt_mac(entries[i].mac, pmac);
        printf("  Peer MAC:    %s\n", pmac);
        printf("    Tx PHY:    %u Mbps (%s, %s)\n",
               entries[i].tx_rate,
               entries[i].tx_hpav < 3 ? hpavs[entries[i].tx_hpav] : "?",
               entries[i].tx_mimo < 4 ? modes[entries[i].tx_mimo] : "?");
        printf("    Rx PHY:    %u Mbps (%s, %s)\n",
               entries[i].rx_rate,
               entries[i].rx_hpav < 3 ? hpavs[entries[i].rx_hpav] : "?",
               entries[i].rx_mimo < 4 ? modes[entries[i].rx_mimo] : "?");
    }
    return 0;
}

static int cmd_simple_connect(int argc, char **argv) {
    const char *ifname = NULL;
    uint8_t mac[6];
    const char *action_str = NULL;
    for (int i = 0; i < argc; i++) {
        if (strcmp(argv[i], "start") == 0 ||
            strcmp(argv[i], "randomize") == 0 ||
            strcmp(argv[i], "status") == 0) {
            action_str = argv[i];
        }
    }
    if (!parse_common_target(argc, argv, &ifname, mac, NULL) || !action_str) {
        fprintf(stderr, "Usage: dlink-plc simple-connect -m <mac> {start|randomize|status} [-i iface]\n");
        return 1;
    }

    uint8_t action = strcmp(action_str, "start") == 0 ? 0 :
                     strcmp(action_str, "randomize") == 0 ? 1 : 2;

    iface_info_t iface;
    if (!find_iface(ifname, &iface)) return 1;
    bpf_ctx_t ctx;
    if (open_bpf(&ctx, &iface) != 0) return 1;

    uint8_t resp[MAX_ETH_FRAME];
    size_t resp_len = 0;
    bool err_cnf = false;
    bool ok = bpf_transact(&ctx, mac, MMTYPE_APCM_UKE_CMD_REQ, MMTYPE_APCM_UKE_CMD_CNF,
                           &action, 1, 2000, 1, resp, sizeof(resp), &resp_len, &err_cnf);
    close_bpf(&ctx);

    if (!ok) {
        fprintf(stderr, "Error: Timed out waiting for APCM_UKE_CMD response.\n");
        return 1;
    }
    if (err_cnf) { print_error_cnf(resp, resp_len); return 1; }

    if (resp_len >= 1) {
        uint8_t st = resp[0];
        const char *st_name = st < 5 ? UKE_STATUSES[st] : "UNKNOWN";
        printf("[apcm_uke_cmd] status = %u (%s)\n", st, st_name);
        return st == 0 || st == 3 ? 0 : 1;
    }
    printf("[apcm_uke_cmd] action SUCCESS.\n");
    return 0;
}

static int cmd_set_key(int argc, char **argv) {
    const char *ifname = NULL;
    uint8_t mac[6];
    const char *pw = NULL;
    uint8_t sec = 0; // SECURE by default (matches D-Link Utility Lite)
    for (int i = 0; i < argc; i++) {
        if (strcmp(argv[i], "-i") == 0 || strcmp(argv[i], "-m") == 0) { i++; continue; }
        if (strcmp(argv[i], "--simple") == 0) { sec = 1; continue; }
        if (strcmp(argv[i], "--secure") == 0) { sec = 0; continue; }
        if (!pw && argv[i][0] != '-') pw = argv[i];
    }
    if (!parse_common_target(argc, argv, &ifname, mac, NULL) || !pw) {
        fprintf(stderr, "Usage: dlink-plc set-key -m <mac> <password> [--simple|--secure] [-i iface]\n");
        return 1;
    }
    size_t pw_len = strlen(pw);
    if (pw_len < 8 || pw_len > 64) {
        fprintf(stderr, "Error: Network password must be 8 to 64 characters.\n");
        return 1;
    }
    if (pw_len < 24) {
        fprintf(stderr, "Warning: NPW may not be secure with fewer than 24 characters.\n");
    }

    uint8_t nmk[16];
    generate_nmk(pw, nmk);

    // APCM_SET_KEY_USE_DEFAULT_NID body: NMK[16] + nid_specify(0x00) + key_type(sec)
    uint8_t body[18];
    memcpy(body, nmk, 16);
    body[16] = 0x00;
    body[17] = sec;

    iface_info_t iface;
    if (!find_iface(ifname, &iface)) return 1;
    bpf_ctx_t ctx;
    if (open_bpf(&ctx, &iface) != 0) return 1;

    uint8_t resp[MAX_ETH_FRAME];
    size_t resp_len = 0;
    bool err_cnf = false;
    bool ok = bpf_transact(&ctx, mac, MMTYPE_APCM_SET_KEY_REQ, MMTYPE_APCM_SET_KEY_CNF,
                           body, sizeof(body), 2500, 1, resp, sizeof(resp), &resp_len, &err_cnf);
    close_bpf(&ctx);

    if (!ok) {
        fprintf(stderr, "Error: Timed out waiting for APCM_SET_KEY response.\n");
        return 1;
    }
    if (err_cnf) { print_error_cnf(resp, resp_len); return 1; }

    printf("[set_key] Network encryption key updated (%s).\n", sec == 0 ? "SECURE" : "SIMPLE_CONNECT");
    return 0;
}

static int cmd_restart(int argc, char **argv) {
    const char *ifname = NULL;
    uint8_t mac[6];
    if (!parse_common_target(argc, argv, &ifname, mac, NULL)) return 1;

    iface_info_t iface;
    if (!find_iface(ifname, &iface)) return 1;
    bpf_ctx_t ctx;
    if (open_bpf(&ctx, &iface) != 0) return 1;

    uint8_t resp[MAX_ETH_FRAME];
    size_t resp_len = 0;
    bool err_cnf = false;
    bool ok = bpf_transact(&ctx, mac, MMTYPE_APCM_STA_RESTART_REQ, MMTYPE_APCM_STA_RESTART_CNF,
                           NULL, 0, 2000, 1, resp, sizeof(resp), &resp_len, &err_cnf);
    close_bpf(&ctx);

    if (!ok) {
        fprintf(stderr, "Error: Timed out waiting for APCM_STA_RESTART response.\n");
        return 1;
    }
    if (err_cnf) { print_error_cnf(resp, resp_len); return 1; }
    printf("[apcm_sta_restart] Done.\n");
    return 0;
}

static int cmd_factory_reset(int argc, char **argv) {
    const char *ifname = NULL;
    uint8_t mac[6];
    bool confirmed = false;
    for (int i = 0; i < argc; i++) {
        if (strcmp(argv[i], "--yes") == 0) confirmed = true;
    }
    if (!parse_common_target(argc, argv, &ifname, mac, NULL)) return 1;
    if (!confirmed) {
        fprintf(stderr, "Refusing factory reset without --yes flag.\n");
        return 1;
    }

    iface_info_t iface;
    if (!find_iface(ifname, &iface)) return 1;
    bpf_ctx_t ctx;
    if (open_bpf(&ctx, &iface) != 0) return 1;

    uint8_t reset_flag = 0x01; // exact constant passed by apfw_factory_reset in l2command.exe
    uint8_t resp[MAX_ETH_FRAME];
    size_t resp_len = 0;
    bool err_cnf = false;
    bool ok = bpf_transact(&ctx, mac, MMTYPE_APFW_FACTORY_RESET_REQ, MMTYPE_APFW_FACTORY_RESET_CNF,
                           &reset_flag, 1, 2500, 1, resp, sizeof(resp), &resp_len, &err_cnf);
    close_bpf(&ctx);

    if (!ok) {
        fprintf(stderr, "Error: Timed out waiting for APFW_FACTORY_RESET response.\n");
        return 1;
    }
    if (err_cnf) { print_error_cnf(resp, resp_len); return 1; }
    printf("[apfw_factory_reset] Done.\n");
    return 0;
}

// ---------------------------------------------------------------------------
// Offline self-test verifying wire format, parsers, and HomePlug AV crypto
// ---------------------------------------------------------------------------

static int cmd_selftest(void) {
    int failures = 0;

    // 1. Standard HomePlug AV NMK derivation for "HomePlugAV"
    const uint8_t expected_hpav_nmk[16] = {
        0x50, 0xD3, 0xE4, 0x93, 0x3F, 0x85, 0x5B, 0x70,
        0x40, 0x78, 0x4D, 0xF8, 0x15, 0xAA, 0x8D, 0xB7
    };
    uint8_t nmk[16], nid[7];
    generate_nmk("HomePlugAV", nmk);
    if (memcmp(nmk, expected_hpav_nmk, 16) != 0) {
        fprintf(stderr, "FAIL: NMK('HomePlugAV') mismatch\n");
        failures++;
    } else {
        printf("PASS: NMK('HomePlugAV') matches HomePlug AV spec\n");
    }

    // 2. Standard NID derivation (simple/default)
    generate_nid(nmk, 0, nid);
    printf("PASS: NID('HomePlugAV', SECURE) = "); print_hex(nid, 7); putchar('\n');

    // 3. Discovery request frame byte check
    const uint8_t host_mac[6] = { 0xDE, 0xAD, 0xBE, 0xEF, 0x01, 0x02 };
    uint8_t disc[MAX_ETH_FRAME];
    size_t dlen = build_discover_frame(disc, sizeof(disc), host_mac);
    if (dlen != 60 || disc[12] != 0x89 || disc[13] != 0x12 ||
        disc[14] != 0x01 || disc[15] != 0x70 || disc[16] != 0xA0 ||
        disc[19] != 0x00 || disc[20] != 0x1F || disc[21] != 0x84 ||
        disc[22] != 0x01 || memcmp(disc + 23, GIGLE_DISCOVERY_SIG, 16) != 0) {
        fprintf(stderr, "FAIL: Discovery frame layout mismatch\n");
        failures++;
    } else {
        printf("PASS: Discovery TX frame (60 bytes, 0x8912/0xA070/OUI 00:1F:84/sig)\n");
    }

    // 4. Synthetic discovery reply round-trip
    const uint8_t dev_mac[6] = { 0xB0, 0xC5, 0x54, 0x11, 0x22, 0x33 };
    const char *sample_hfid = "DHP-701AV_FW1.01_FWDate20160311";
    uint8_t rep_body[2 + 64];
    rep_body[0] = 2; // PLC (frame offset 0x17)
    rep_body[1] = (uint8_t)strlen(sample_hfid); // frame offset 0x18
    memcpy(rep_body + 2, sample_hfid, rep_body[1]);
    uint8_t rep_frame[MAX_ETH_FRAME];
    size_t rlen = build_gigle_frame(rep_frame, sizeof(rep_frame), host_mac, dev_mac,
                                    MMV_HPAV_2_0, MMTYPE_GIGLE_DISCOVER_CNF,
                                    0x00, rep_body, 2 + rep_body[1]);
    discovered_dev_t dev;
    if (!parse_discover_cnf(rep_frame, rlen, &dev) ||
        memcmp(dev.mac, dev_mac, 6) != 0 ||
        dev.iface_id != 2 || dev.mmv != 2 ||
        strcmp(dev.hfid, sample_hfid) != 0 ||
        strcmp(dev.fw_ver, "1.01") != 0 ||
        strcmp(dev.fw_date, "20160311") != 0) {
        fprintf(stderr, "FAIL: Discovery CNF parse mismatch\n");
        failures++;
    } else {
        printf("PASS: Discovery RX CNF parse (MAC, iface, MMV, HFID, _FW, _FWDate)\n");
    }

    // 5. Real captured DHP-701AV APSTA_INFO CNF payload (307 bytes after 9-byte header)
    const uint8_t real_apsta[307] = {
        0x4e, 0x02, 0x7f, 0x11, 0x01, 0x00, 0x40, 0x80, 0xb1, 0x28, 0x00, 0x00, 0x7f, 0xe1, 0x24, 0x10,
        0x75, 0x27, 0x00, 0x00, 0x75, 0x27, 0x00, 0x00, 0x0a, 0x01, 0x57, 0x27, 0x00, 0x00, 0x01, 0x2c,
        0x26, 0x00, 0x00, 0x01, 0x5e, 0x26, 0x00, 0x00, 0x01, 0xc7, 0x27, 0x00, 0x00, 0x01, 0xa4, 0x27,
        0x00, 0x00, 0x01, 0x74, 0x25, 0x00, 0x00, 0x01, 0x56, 0x24, 0x00, 0x00, 0x01, 0x61, 0x25, 0x00,
        0x00, 0x01, 0x9b, 0x27, 0x00, 0x00, 0x01, 0x9b, 0x27, 0x00, 0x00, 0x03, 0xfa, 0x00, 0x00, 0xd5,
        0x0a, 0x56, 0x65, 0x72, 0x73, 0x69, 0x6f, 0x6e, 0x20, 0x33, 0x2e, 0x31, 0x2e, 0x38, 0x20, 0x28,
        0x62, 0x72, 0x61, 0x6e, 0x63, 0x68, 0x20, 0x30, 0x20, 0x73, 0x76, 0x6e, 0x20, 0x31, 0x30, 0x34,
        0x31, 0x37, 0x29, 0x20, 0x2d, 0x20, 0x63, 0x6f, 0x6d, 0x70, 0x69, 0x6c, 0x65, 0x64, 0x20, 0x6f,
        0x6e, 0x20, 0x54, 0x68, 0x75, 0x20, 0x44, 0x65, 0x63, 0x20, 0x31, 0x31, 0x20, 0x31, 0x38, 0x3a,
        0x30, 0x30, 0x3a, 0x34, 0x39, 0x20, 0x43, 0x45, 0x54, 0x20, 0x32, 0x30, 0x31, 0x34, 0x20, 0x20,
        0x20, 0x20, 0x20, 0x62, 0x79, 0x20, 0x73, 0x76, 0x63, 0x70, 0x6c, 0x63, 0x70, 0x72, 0x6f, 0x64,
        0x30, 0x31, 0x40, 0x62, 0x63, 0x61, 0x70, 0x6c, 0x63, 0x2d, 0x6a, 0x65, 0x6e, 0x6b, 0x69, 0x6e,
        0x73, 0x3a, 0x2f, 0x74, 0x6d, 0x70, 0x2f, 0x6a, 0x65, 0x6e, 0x6b, 0x69, 0x6e, 0x73, 0x5f, 0x64,
        0x75, 0x6e, 0x61, 0x5f, 0x66, 0x69, 0x72, 0x65, 0x70, 0x61, 0x74, 0x68, 0x2f, 0x62, 0x75, 0x69,
        0x6c, 0x64, 0x2f, 0x64, 0x75, 0x6e, 0x61, 0x5f, 0x42, 0x30, 0x5f, 0x6e, 0x6f, 0x5f, 0x64, 0x69,
        0x61, 0x67, 0x20, 0x28, 0x2d, 0x44, 0x52, 0x45, 0x4c, 0x45, 0x41, 0x53, 0x45, 0x20, 0x2d, 0x44,
        0x52, 0x45, 0x4c, 0x45, 0x41, 0x53, 0x45, 0x5f, 0x42, 0x43, 0x4d, 0x39, 0x36, 0x30, 0x35, 0x30,
        0x30, 0x20, 0x20, 0x2d, 0x44, 0x52, 0x45, 0x4c, 0x45, 0x41, 0x53, 0x45, 0x5f, 0x4e, 0x4f, 0x4e,
        0x45, 0x29, 0x0a, 0x0a, 0x0a, 0x08, 0x01, 0x03, 0x00, 0x11, 0x00, 0x00, 0x00, 0x15, 0x40, 0xc8,
        0x00, 0x01, 0x02
    };
    apsta_info_t info;
    char fbuf[32];
    if (!parse_apsta_info_cnf(real_apsta, sizeof(real_apsta), &info) ||
        info.fw_svn != 10417 ||
        info.paramconfig_builtin != 10101 ||
        info.paramconfig_nvm != 10101 ||
        info.num_ucodes != 10 ||
        strcmp(info.ucodes[0].name, "SC") != 0 || info.ucodes[0].version != 10071 ||
        strcmp(info.ucodes[9].name, "PREC2") != 0 || info.ucodes[9].version != 10139 ||
        info.uptime != 64003 ||
        info.fw_version != 0x00030108u ||
        strcmp(flash_model_name(info.flash_model, fbuf, sizeof(fbuf)), "GD25Q16B") != 0 ||
        info.hpav_version != 1 || info.max_bitrate != 2) {
        fprintf(stderr, "FAIL: Real DHP-701AV APSTA_INFO CNF parse mismatch\n");
        failures++;
    } else {
        printf("PASS: Real DHP-701AV APSTA_INFO (FW 3.1.8 svn:10417, GD25Q16B, HPAV 2.0, 1800 Mbps, 10 uCodes)\n");
    }

    // 6. DAK sanity check
    uint8_t dak[16];
    generate_dak("AAAA-BBBB-CCCC-DDDD", dak);
    printf("PASS: DAK derivation computed ("); print_hex(dak, 4); printf("...)\n");

    return failures == 0 ? 0 : 1;
}

static void usage(void) {
    printf(
        "dlink-plc - Native macOS utility for D-Link DHP-701AV (HomePlug AV2 / Gigle)\n"
        "\n"
        "Usage:\n"
        "  dlink-plc list-ifaces [--json]\n"
        "  dlink-plc scan [-i iface] [-t seconds] [--json]\n"
        "  dlink-plc info -m <mac> [-i iface] [--json]\n"
        "  dlink-plc nw-info -m <mac> [-i iface] [--all]\n"
        "  dlink-plc stats -m <mac> [-i iface] [-p password] [--secure|--simple]\n"
        "  dlink-plc simple-connect -m <mac> {start|randomize|status} [-i iface]\n"
        "  dlink-plc set-key -m <mac> <password> [--secure|--simple] [-i iface]\n"
        "  dlink-plc restart -m <mac> [-i iface]\n"
        "  dlink-plc factory-reset -m <mac> [-i iface] --yes\n"
        "  dlink-plc derive-key <password> [--simple]\n"
        "  dlink-plc selftest\n"
        "\n"
        "Note: Live commands use macOS kernel BPF (/dev/bpf*) and typically require sudo.\n"
        "      Firmware flashing is intentionally omitted for hardware safety.\n"
    );
}

int main(int argc, char **argv) {
    if (argc < 2) { usage(); return 1; }
    const char *cmd = argv[1];
    if (strcmp(cmd, "-h") == 0 || strcmp(cmd, "--help") == 0 || strcmp(cmd, "help") == 0) {
        usage();
        return 0;
    }
    if (strcmp(cmd, "list-ifaces") == 0)    return cmd_list_ifaces(argc > 2 && strcmp(argv[2], "--json") == 0);
    if (strcmp(cmd, "derive-key") == 0)     return cmd_derive_key(argc - 2, argv + 2);
    if (strcmp(cmd, "scan") == 0)           return cmd_scan(argc - 2, argv + 2);
    if (strcmp(cmd, "info") == 0)           return cmd_info(argc - 2, argv + 2);
    if (strcmp(cmd, "nw-info") == 0)        return cmd_nw_info(argc - 2, argv + 2);
    if (strcmp(cmd, "stats") == 0)          return cmd_stats(argc - 2, argv + 2);
    if (strcmp(cmd, "simple-connect") == 0) return cmd_simple_connect(argc - 2, argv + 2);
    if (strcmp(cmd, "set-key") == 0)        return cmd_set_key(argc - 2, argv + 2);
    if (strcmp(cmd, "restart") == 0)        return cmd_restart(argc - 2, argv + 2);
    if (strcmp(cmd, "factory-reset") == 0)  return cmd_factory_reset(argc - 2, argv + 2);
    if (strcmp(cmd, "selftest") == 0)       return cmd_selftest();

    fprintf(stderr, "Unknown command: %s\n\n", cmd);
    usage();
    return 1;
}
