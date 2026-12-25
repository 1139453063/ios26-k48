#!/usr/bin/env python3
"""0202: RNDIS media-connect indication after KEEPALIVE_CMPLT (k77 behavior).
Windows rndismp6 creates the adapter and reads LinkSpeed but stays
MediaConnectionState=Disconnected until it receives REMOTE_NDIS_INDICATE_STATUS
with NDIS_STATUS_MEDIA_CONNECT (0x4001000b).  Old k77 queued this after the
KEEPALIVE_CMPLT GET_ENCAPSULATED_RESPONSE completed.  Also re-arm EP0 SETUP
before ringing the EP_INT RESPONSE_AVAILABLE doorbell (k77 order).
"""
from pathlib import Path

p = Path("bsd/dev/sweet_usb.c")
s = p.read_text()
if "0202 RNDIS" in s:
    print("0202: already applied")
    raise SystemExit(0)

old = """\tbool        rndis_send;
\tbool        rndis_send_armed;
\tbool        rndis_notify;
"""
new = """\tbool        rndis_send;
\tbool        rndis_send_armed;
\tbool        rndis_notify;
\tbool        rndis_keepalive_cmplt; /* 0202 RNDIS: queue MEDIA_CONNECT */
"""
assert s.count(old) == 1
s = s.replace(old, new, 1)

# GET_ENCAPSULATED_RESPONSE: remember if the response being sent is KEEPALIVE_CMPLT
old = """\t\t\t\t\tn = MIN((uint32_t)length, ud.rndis_resp_len);
\t\t\t\t\tmemcpy(data, ud.rndis_resp, n);
\t\t\t\t\tud.rndis_resp_len = 0;
"""
new = """\t\t\t\t\tn = MIN((uint32_t)length, ud.rndis_resp_len);
\t\t\t\t\tmemcpy(data, ud.rndis_resp, n);
\t\t\t\t\tif (ud.rndis_resp_len >= 4 && rd32(ud.rndis_resp) == 0x80000008) {
\t\t\t\t\t\tud.rndis_keepalive_cmplt = true; /* 0202 RNDIS */
\t\t\t\t\t}
\t\t\t\t\tud.rndis_resp_len = 0;
"""
assert s.count(old) == 1
s = s.replace(old, new, 1)

# EP0_STATUS: rearm SETUP first, then queue MEDIA_CONNECT after KEEPALIVE_CMPLT, then notify
old = """\t\tcase EP0_STATUS:
\t\t\tif (ud.rndis_notify && ud.configured) {
\t\t\t\tud.rndis_notify = false;
\t\t\t\tud_rndis_notify_response();
\t\t\t}
\t\t\tud_start_setup();
\t\t\tbreak;
"""
new = """\t\tcase EP0_STATUS:
\t\t\tud_start_setup();
\t\t\tif (ud.rndis_keepalive_cmplt) { /* 0202 RNDIS: media connect */
\t\t\t\tuint8_t *r = ud.rndis_resp;
\t\t\t\tud.rndis_keepalive_cmplt = false;
\t\t\t\tbzero(r, 20);
\t\t\t\twr32(r + 0, 7);          /* REMOTE_NDIS_INDICATE_STATUS_MSG */
\t\t\t\twr32(r + 4, 20);
\t\t\t\twr32(r + 8, 0x4001000b); /* NDIS_STATUS_MEDIA_CONNECT */
\t\t\t\twr32(r + 12, 0);
\t\t\t\twr32(r + 16, 0);
\t\t\t\tud.rndis_resp_len = 20;
\t\t\t\tud.rndis_notify = true;
\t\t\t\tprintf("SWEET RNDIS: queue MEDIA_CONNECT indicate\\n");
\t\t\t}
\t\t\tif (ud.rndis_notify && ud.configured) {
\t\t\t\tud.rndis_notify = false;
\t\t\t\tud_rndis_notify_response();
\t\t\t}
\t\t\tbreak;
"""
assert s.count(old) == 1
s = s.replace(old, new, 1)

p.write_text(s)
print("0202: RNDIS media connect queued")
