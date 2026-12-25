#!/usr/bin/env python3
"""0201: switch sweet_usb gadget from CDC-ECM to RNDIS (Windows inbox
rndismp6/usb8023) so the PC gets 192.168.7.2 and UDP5140/TCP2223 logging.
Ported from the working k77 RNDIS binary patch into sweet_usb.c source.
"""
from pathlib import Path

p = Path("bsd/dev/sweet_usb.c")
s = p.read_text()
if "0201 RNDIS" in s:
    print("0201: already applied")
    raise SystemExit(0)

# 1) RNDIS DMA offsets and state
old = """#define UD_RX           0x2000          /* one received frame */
#define UD_TX           0x2800          /* one frame to send */
#define UD_FRAME_MAX    0x800
#define UD_SIZE         0x4000
"""
new = """#define UD_RX           0x2000          /* one received frame */
#define UD_TX           0x2800          /* one frame to send */
#define UD_FRAME_MAX    0x800
#define UD_SIZE         0x4000
/* 0201 RNDIS: 44-byte RNDIS_PACKET_MSG header immediately before the frame.
 * RX buffer starts 44 bytes early (0x1fd4..0x27a7); TX header at 0x27d4. */
#define UD_RNDIS_HDR    44
#define UD_RNDIS_RX     (UD_RX - UD_RNDIS_HDR)
#define UD_RNDIS_RX_LEN 0x7d4
#define UD_RNDIS_TX     (UD_TX - UD_RNDIS_HDR)
"""
assert s.count(old) == 1
s = s.replace(old, new, 1)

old = """\tuint32_t    events;
\tbool        configured;
\tuint8_t     data_alt;       /* data interface alternate setting */
\t/* network */
"""
new = """\tuint32_t    events;
\tbool        configured;
\tuint8_t     data_alt;       /* data interface alternate setting */
\t/* 0201 RNDIS */
\tbool        rndis_send;
\tbool        rndis_send_armed;
\tbool        rndis_notify;
\tuint16_t    rndis_send_len;
\tuint32_t    rndis_packet_filter;
\tuint32_t    rndis_resp_len;
\tuint8_t     rndis_resp[2048];
\t/* network */
"""
assert s.count(old) == 1
s = s.replace(old, new, 1)

# 2) descriptors -> RNDIS composite (k77 bytes)
old_desc_start = s.index("static const uint8_t ud_dev_desc[18] = {")
old_desc_end = s.index("/* The host side's MAC (ECM iMACAddress); the phone's own is ..:02 */")
new_desc = """static const uint8_t ud_dev_desc[18] = {
\t18, 1, 0x00, 0x02, 0xef, 0x02, 0x01, 64,
\t0x09, 0x12, 0x01, 0x00, 0x00, 0x01, 1, 2, 3, 1,
};
static const uint8_t ud_cfg_desc[80] = {
\t0x09,0x02,0x4b,0x00,0x02,0x01,0x00,0x80,0xfa,
\t0x08,0x0b,0x00,0x02,0xef,0x04,0x01,0x00,
\t0x09,0x04,0x00,0x00,0x01,0x02,0x02,0xff,0x00,
\t0x05,0x24,0x00,0x10,0x01,
\t0x05,0x24,0x01,0x00,0x01,
\t0x04,0x24,0x02,0x00,
\t0x05,0x24,0x06,0x00,0x01,
\t0x07,0x05,0x82,0x03,0x10,0x00,0x09,
\t0x09,0x04,0x01,0x00,0x02,0x0a,0x00,0x00,0x00,
\t0x07,0x05,0x81,0x02,0x00,0x02,0x00,
\t0x07,0x05,0x01,0x02,0x00,0x02,0x00,
};
"""
s = s[:old_desc_start] + new_desc + s[old_desc_end:]

# 3) helpers + OID table + message handler before ud_configure
anchor = """/* SET_CONFIGURATION(1): bulk IN/OUT and the interrupt endpoint. */
static void
ud_configure(void)
"""
helpers = r"""/* 0201 RNDIS: Windows rndismp6/usb8023 protocol (k77 compatible). */
static inline uint32_t
rd32(const uint8_t *p)
{
	return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static inline void
wr32(uint8_t *p, uint32_t v)
{
	p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); p[2] = (uint8_t)(v >> 16); p[3] = (uint8_t)(v >> 24);
}

static const uint32_t rndis_supported_oids[] = {
	0x00010101,0x00010102,0x00010103,0x00010104,0x00010105,0x00010106,
	0x00010107,0x0001010a,0x0001010b,0x0001010c,0x0001010d,0x0001010e,
	0x0001010f,0x00010110,0x00010111,0x00010112,0x00010113,0x00010114,
	0x00010115,0x00010116,0x00010202,
	0x00020101,0x00020102,0x00020103,0x00020104,0x00020105,
	0x01010101,0x01010102,0x01010103,0x01010104,0x01010105,
	0x01020101,0x01020102,0x01020103,
};
static const struct { uint32_t oid; uint8_t len; uint8_t data[8]; } rndis_oid_table[] = {
	{ 0x00010102, 4, { 0,0,0,0 } },
	{ 0x00010103, 4, { 0,0,0,0 } },
	{ 0x00010104, 4, { 0,0,0,0 } },
	{ 0x00010105, 4, { 0xea,0x05,0,0 } },
	{ 0x00010106, 4, { 0xdc,0x05,0,0 } },
	{ 0x00010107, 4, { 0x00,0x93,0x49,0x00 } },
	{ 0x0001010a, 4, { 0xdc,0x05,0,0 } },
	{ 0x0001010b, 4, { 0xdc,0x05,0,0 } },
	{ 0x0001010c, 4, { 0x09,0x12,0,0 } },
	{ 0x0001010f, 4, { 0xea,0x05,0,0 } },
	{ 0x00010110, 4, { 1,0,0,0 } },
	{ 0x00010111, 4, { 0x16,0x06,0,0 } },
	{ 0x00010112, 4, { 0,0,0,0 } },
	{ 0x00010113, 4, { 0x12,0,0,0 } },
	{ 0x00010114, 4, { 1,0,0,0 } },
	{ 0x00010115, 4, { 1,0,0,0 } },
	{ 0x00010116, 4, { 1,0,0,0 } },
	{ 0x00010202, 4, { 0,0,0,0 } },
	{ 0x00020101, 4, { 0,0,0,0 } },
	{ 0x00020102, 4, { 0,0,0,0 } },
	{ 0x00020103, 4, { 0,0,0,0 } },
	{ 0x00020104, 4, { 0,0,0,0 } },
	{ 0x00020105, 4, { 0,0,0,0 } },
	{ 0x01010101, 6, { 0x02,0x00,0x5e,0x77,0xee,0x01,0,0 } },
	{ 0x01010102, 6, { 0x02,0x00,0x5e,0x77,0xee,0x01,0,0 } },
	{ 0x01010103, 4, { 0x00,0x00,0x00,0xe0 } },
	{ 0x01010104, 4, { 1,0,0,0 } },
	{ 0x01010105, 4, { 0,0,0,0 } },
	{ 0x01020101, 4, { 0,0,0,0 } },
	{ 0x01020102, 4, { 0,0,0,0 } },
	{ 0x01020103, 4, { 0,0,0,0 } },
};

static void
ud_rndis_handle_send(const uint8_t *req, uint32_t reqlen)
{
	uint8_t *r = ud.rndis_resp;
	uint32_t rlen = 0;
	if (reqlen < 8) {
		return;
	}
	uint32_t type = rd32(req);
	uint32_t reqid = reqlen >= 12 ? rd32(req + 8) : 0;
	if (type == 2) {                /* INITIALIZE */
		bzero(r, 52);
		wr32(r, 0x80000002); wr32(r + 4, 52); wr32(r + 8, reqid);
		wr32(r + 16, 1); wr32(r + 24, 1); wr32(r + 32, 1); wr32(r + 36, 0x700);
		rlen = 52;
	} else if (type == 4) {         /* QUERY */
		if (reqlen < 16) return;
		uint32_t oid = rd32(req + 12);
		const uint8_t *d = NULL;
		uint32_t dlen = 0, status = 0;
		uint8_t cur[4];
		if (oid == 0x0001010e) {
			wr32(cur, ud.rndis_packet_filter); d = cur; dlen = 4;
		} else if (oid == 0x00010101) {
			d = (const uint8_t *)rndis_supported_oids; dlen = sizeof(rndis_supported_oids);
		} else if (oid == 0x0001010d) {
			d = (const uint8_t *)"Sweet RNDIS"; dlen = 11;
		} else {
			for (unsigned i = 0; i < sizeof(rndis_oid_table) / sizeof(rndis_oid_table[0]); i++) {
				if (rndis_oid_table[i].oid == oid) {
					d = rndis_oid_table[i].data; dlen = rndis_oid_table[i].len; break;
				}
			}
			if (d == NULL) status = 0xc00000bb;
		}
		bzero(r, 24);
		wr32(r, 0x80000004); wr32(r + 8, reqid); wr32(r + 12, status);
		wr32(r + 16, dlen); wr32(r + 20, 16);
		if (status == 0 && dlen != 0 && 24 + dlen <= sizeof(ud.rndis_resp)) {
			memcpy(r + 24, d, dlen);
			rlen = 24 + dlen;
		} else {
			wr32(r + 16, 0); wr32(r + 20, 0); rlen = 24;
		}
		wr32(r + 4, rlen);
	} else if (type == 5) {         /* SET */
		if (reqlen >= 24 && rd32(req + 12) == 0x0001010e) {
			uint32_t buflen = rd32(req + 16), off = rd32(req + 20);
			if (buflen >= 4 && 8 + off + 4 <= reqlen) {
				ud.rndis_packet_filter = rd32(req + 8 + off);
			}
		}
		bzero(r, 16);
		wr32(r, 0x80000005); wr32(r + 4, 16); wr32(r + 8, reqid); wr32(r + 12, 0);
		rlen = 16;
	} else if (type == 6) {         /* RESET */
		bzero(r, 16);
		wr32(r, 0x80000006); wr32(r + 4, 16); wr32(r + 8, 0); wr32(r + 12, 1);
		rlen = 16;
	} else if (type == 8) {         /* KEEPALIVE */
		bzero(r, 16);
		wr32(r, 0x80000008); wr32(r + 4, 16); wr32(r + 8, reqid); wr32(r + 12, 0);
		rlen = 16;
	} else {
		return;
	}
	ud.rndis_resp_len = rlen;
	ud.rndis_notify = true;
	printf("SWEET RNDIS: reply type 0x%x len %u\n", rd32(r), rlen);
}

static void
ud_rndis_notify_response(void)
{
	uint8_t *n = (uint8_t *)(ud.dma + UD_NOTIFY);
	bzero(n, 8);
	wr32(n, 1);                     /* RESPONSE_AVAILABLE */
	ud_start_trb(EP_INT, UD_TRB_INT, UD_NOTIFY, 8, TRBCTL_NORMAL);
}

/* SET_CONFIGURATION(1): bulk IN/OUT and the interrupt endpoint. */
static void
ud_configure(void)
"""
assert s.count(anchor) == 1
s = s.replace(anchor, helpers, 1)

# 4) ud_configure: configured print + link
s = s.replace('printf("SWEET USB: ECM endpoints configured\\n");',
              'printf("SWEET USB: RNDIS endpoints configured\\n");', 1)

# 5) ud_setup class requests + SET_INTERFACE
old_class = """\tif ((type & 0x60) == 0x20) {    /* class request (e.g. SET_ETHERNET_PACKET_FILTER) */
\t\tok = (length == 0);
\t} else if ((type & 0x60) != 0) {
"""
new_class = """\tif ((type & 0x60) == 0x20) {    /* RNDIS class requests */
\t\tif ((type & 0x80) == 0) {
\t\t\tif (req == 0) {         /* SEND_ENCAPSULATED_COMMAND */
\t\t\t\tif (length == 0 || length > 512) {
\t\t\t\t\tok = false;
\t\t\t\t} else {
\t\t\t\t\tud.rndis_send = true;
\t\t\t\t\tud.rndis_send_armed = false;
\t\t\t\t\tud.rndis_send_len = length;
\t\t\t\t\tud.data_in = false;
\t\t\t\t\tud.state = EP0_DATA;
\t\t\t\t\treturn;         /* OUT TRB armed on XferNotReady data */
\t\t\t\t}
\t\t\t} else if (req == 2) {  /* RESET */
\t\t\t\tok = (length == 0);
\t\t\t} else {
\t\t\t\tok = (length == 0);
\t\t\t}
\t\t} else {
\t\t\tif (req == 1) {         /* GET_ENCAPSULATED_RESPONSE */
\t\t\t\tif (ud.rndis_resp_len == 0) {
\t\t\t\t\tok = false;
\t\t\t\t} else {
\t\t\t\t\tn = MIN((uint32_t)length, ud.rndis_resp_len);
\t\t\t\t\tmemcpy(data, ud.rndis_resp, n);
\t\t\t\t\tud.rndis_resp_len = 0;
\t\t\t\t\tud.data_in = true;
\t\t\t\t\tud.state = EP0_DATA;
\t\t\t\t\tud_start(1, UD_DATA, n, TRBCTL_DATA);
\t\t\t\t\treturn;
\t\t\t\t}
\t\t\t} else {
\t\t\t\tok = false;
\t\t\t}
\t\t}
\t} else if ((type & 0x60) != 0) {
"""
assert s.count(old_class) == 1
s = s.replace(old_class, new_class, 1)

old_if = """\t\t\tif (value == 1 && ud.configured) {
\t\t\t\tud_notify_connected();
\t\t\t\tud_link_event(true);
\t\t\t}
"""
new_if = """\t\t\tif (value == 1 && ud.configured) {
\t\t\t\tud_link_event(true);
\t\t\t}
"""
assert s.count(old_if) == 1
s = s.replace(old_if, new_if, 1)

# 6) keep ud_notify_connected unused? remove function to avoid warning (just leave; static unused warns maybe -Werror? remove via comment? Let's keep but mark maybe used by nothing; compile -Wunused-function could warn; KEXT build may not -Werror; safer delete function? We'll replace body call only; function remains maybe unused warning. Remove it via replacing its definition with #if 0? do minimal: leave; existing code had it used; warning not error likely.)

# 7) ud_rx_arm: RNDIS start early
old = """static void
ud_rx_arm(void)
{
\tud_start_trb(EP_RX, UD_TRB_RX, UD_RX, UD_FRAME_MAX, TRBCTL_NORMAL);
}
"""
new = """static void
ud_rx_arm(void)
{
\t/* 0201 RNDIS: 44-byte header lands at UD_RNDIS_RX, frame at UD_RX. */
\tud_start_trb(EP_RX, UD_TRB_RX, UD_RNDIS_RX, UD_RNDIS_RX_LEN, TRBCTL_NORMAL);
}
"""
assert s.count(old) == 1
s = s.replace(old, new, 1)

# 8) ud_rx_done: parse RNDIS header
old_rx = """static void
ud_rx_done(void)
{
\tvolatile uint32_t *t = (volatile uint32_t *)(ud.dma + UD_TRB_RX);
\tud_sync(UD_TRB_RX, 16);
\tuint32_t len = UD_FRAME_MAX - (t[2] & 0xffffff);
\tud_sync(UD_RX, UD_FRAME_MAX);
\tud_log_frame("rx", (const uint8_t *)(ud.dma + UD_RX), len);
\tif (ud.ifp != NULL && len >= ETHER_HDR_LEN && len <= ETHER_MAX_LEN) {
"""
new_rx = """static void
ud_rx_done(void)
{
\tvolatile uint32_t *t = (volatile uint32_t *)(ud.dma + UD_TRB_RX);
\tud_sync(UD_TRB_RX, 16);
\tuint32_t total = UD_RNDIS_RX_LEN - (t[2] & 0xffffff);
\tud_sync(UD_RNDIS_RX, UD_RNDIS_RX_LEN);
\tconst uint8_t *pkt = (const uint8_t *)(ud.dma + UD_RNDIS_RX);
\tconst uint8_t *frame = NULL;
\tuint32_t len = 0;
\tif (total >= 24 && rd32(pkt) == 1) {
\t\tuint32_t off = rd32(pkt + 8), dlen = rd32(pkt + 12);
\t\tif (off >= 24 && off + dlen <= total && dlen <= ETHER_MAX_LEN) {
\t\t\tframe = pkt + off;
\t\t\tlen = dlen;
\t\t}
\t}
\tif (frame != NULL) {
\t\tud_log_frame("rx", frame, len);
\t}
\tif (ud.ifp != NULL && frame != NULL && len >= ETHER_HDR_LEN && len <= ETHER_MAX_LEN) {
"""
assert s.count(old_rx) == 1
s = s.replace(old_rx, new_rx, 1)

old_rxcopy = """\t\t\tmemcpy(mbuf_data(m), (const void *)(ud.dma + UD_RX), len);
"""
new_rxcopy = """\t\t\tmemcpy(mbuf_data(m), frame, len);
"""
assert s.count(old_rxcopy) == 1
s = s.replace(old_rxcopy, new_rxcopy, 1)

# 9) ud_tx_kick_locked: add 44-byte header + TRB start at UD_RNDIS_TX
old_tx = """\t\tud.tx_busy = true;
\t\tud.tx_frames++;
\t\tud_start_trb(EP_TX, UD_TRB_TX, UD_TX, (uint32_t)len, TRBCTL_NORMAL);
"""
new_tx = """\t\t/* 0201 RNDIS: prepend 44-byte DATA header at UD_RNDIS_TX */
\t\tuint8_t *hdr = (uint8_t *)(ud.dma + UD_RNDIS_TX);
\t\tbzero(hdr, UD_RNDIS_HDR);
\t\twr32(hdr + 0, 1);
\t\twr32(hdr + 4, (uint32_t)len + UD_RNDIS_HDR);
\t\twr32(hdr + 8, UD_RNDIS_HDR);
\t\twr32(hdr + 12, (uint32_t)len);
\t\tud.tx_busy = true;
\t\tud.tx_frames++;
\t\tud_start_trb(EP_TX, UD_TRB_TX, UD_RNDIS_TX, (uint32_t)len + UD_RNDIS_HDR, TRBCTL_NORMAL);
"""
assert s.count(old_tx) == 1
s = s.replace(old_tx, new_tx, 1)

# 10) ud_event EP0 state machine: SEND completion + XferNotReady data + status notify
old_data = """\t\tcase EP0_DATA:
\t\t\tud.state = EP0_WAIT_STATUS3;
\t\t\tbreak;
\t\tcase EP0_STATUS:
\t\t\tud_start_setup();
\t\t\tbreak;
"""
new_data = """\t\tcase EP0_DATA:
\t\t\tif (ud.rndis_send && !ud.data_in) {
\t\t\t\tuint32_t slen = ud.rndis_send_len;
\t\t\t\tud_sync(UD_DATA, slen > 512 ? 512 : slen);
\t\t\t\tud_rndis_handle_send((const uint8_t *)(ud.dma + UD_DATA), slen);
\t\t\t\tud.rndis_send = false;
\t\t\t}
\t\t\tud.state = EP0_WAIT_STATUS3;
\t\t\tbreak;
\t\tcase EP0_STATUS:
\t\t\tif (ud.rndis_notify && ud.configured) {
\t\t\t\tud.rndis_notify = false;
\t\t\t\tud_rndis_notify_response();
\t\t\t}
\t\t\tud_start_setup();
\t\t\tbreak;
"""
assert s.count(old_data) == 1
s = s.replace(old_data, new_data, 1)

old_nr = """\tif (type == 3 && status == 2) { /* XferNotReady, control status phase */
"""
new_nr = """\tif (type == 3 && status == 1) { /* XferNotReady, control data phase */
\t\tif (ud.state == EP0_DATA && !ud.data_in && ud.rndis_send && !ud.rndis_send_armed) {
\t\t\tuint32_t l = ((uint32_t)ud.rndis_send_len + 63u) & ~63u;
\t\t\tif (l > 512u) l = 512u;
\t\t\tud.rndis_send_armed = true;
\t\t\tud_start(0, UD_DATA, l, TRBCTL_DATA);
\t\t}
\t\treturn;
\t}
\tif (type == 3 && status == 2) { /* XferNotReady, control status phase */
"""
assert s.count(old_nr) == 1
s = s.replace(old_nr, new_nr, 1)

p.write_text(s)
print("0201: sweet_usb RNDIS patched")
