"""Сетевой стенд для проверки защиты ядра в QEMU без NAT.

QEMU запускается с `-netdev dgram`: каждый Ethernet-кадр гостя приходит в
UDP-сокет этого скрипта, а кадры скрипта уходят гостю. Скрипт изображает сеть
(см. режимы ниже): отвечает на ARP за любой адрес, кроме гостя, раздаёт DHCP, ведёт минимальный TCP
с любого адреса (рукопожатие, данные, подтверждения, без повторных передач —
канал без потерь) и отправляет ping. Так клиенты видны гостю со своими IP,
а полуоткрытые соединения и ICMP доходят до ядра (в user-сети QEMU рукопожатие
завершает сам QEMU, а ping до гостя не доходит).

  netlab.py guard MODE LISTEN_PORT QEMU_PORT   проверки защиты, вывод ok/FAIL
  netlab.py fair MODE LISTEN_PORT QEMU_PORT    справедливая доля входной точки
  netlab.py sharedport MODE LISTEN_PORT QEMU_PORT  два сайта на одном порту входной точки
  netlab.py sharedtls MODE LISTEN_PORT QEMU_PORT  то же по HTTPS
  netlab.py sharedh2 MODE LISTEN_PORT QEMU_PORT  то же для потоков HTTP/2
                                               (Bun на порту 3000, этап 4;
                                               FAIR_H2=1 — и HTTP/2 у wsos-tls
                                               на 443, этап 13)
  netlab.py loss MODE LISTEN_PORT QEMU_PORT    потери в канале: каждый N-й
                                               сегмент с данными от гостя
                                               выброшен (LOSS_EVERY, 29);
                                               скачивания целы, повторы TCP
                                               без долгих пауз
  netlab.py keepalive MODE LISTEN_PORT QEMU_PORT  keep-alive исходящих
                                               соединений программы (RESILIENCE
                                               Т1): собеседник 198.51.100.200:5432
                                               пропадает без FIN
  netlab.py synflood MODE LISTEN_PORT QEMU_PORT  SYN-флуд с подменой
                                               адресов: режим SYN cookies,
                                               честные клиенты проходят (С5)
  netlab.py dhcp hetzner LISTEN_PORT QEMU_PORT  DHCP отвечает через 9 с
                                               после первого запроса (гость
                                               берёт запасной адрес, затем
                                               аренду), при продлении — NAK и
                                               новый адрес (С10)
  netlab.py slowloris MODE LISTEN_PORT QEMU_PORT  медленные заголовки с 6
                                               адресов: честные клиенты
                                               обслужены, медленные закрыты
                                               (С6)
  netlab.py tlsseats MODE LISTEN_PORT QEMU_PORT  места терминатора TLS заняты
                                               160 адресами по одному
                                               соединению: новые клиенты
                                               обслужены
  netlab.py ipv6 ipv6 LISTEN_PORT QEMU_PORT    IPv6 и дополнительные адреса
                                               (tools/test-ipv6.sh)
  netlab.py dhcp6 ipv6 LISTEN_PORT QEMU_PORT   адрес IPv6 от сервера DHCPv6:
                                               продление, конец аренды, чужие
                                               ответы, выключение (QMP_PORT)
  netlab.py ipv6app ipv6 LISTEN_PORT QEMU_PORT программа на Bun за входной
                                               точкой: клиенты IPv6
  netlab.py pmtu ipv6 LISTEN_PORT QEMU_PORT    узкое звено (MTU 1400 для IPv4,
                                               1280 для IPv6): крупные пакеты
                                               гостя отброшены, гостю — ICMP
                                               «Fragmentation Needed» и «Packet
                                               Too Big»; BIG.BIN доходит целым.
                                               Затем то же звено без ICMP
                                               (чёрная дыра MTU)
  netlab.py serve MODE LISTEN_PORT QEMU_PORT   сеть `wsos dev --net lab`: порты
                                               хоста (NETLAB_FORWARD="127.0.0.1:
                                               8443=443,…") — в гостя, каждое
                                               соединение — со своего адреса
                                               клиента (NETLAB_CLIENTS, 4 по
                                               кругу); TCP с окном и повторами.
                                               Исходящих из гостя наружу нет

Режимы:
  lan      подсеть 10.0.2.0/24 без DHCP: гость берёт статический адрес 10.0.2.15,
           клиенты — соседи по подсети 10.0.2.x
  hetzner  как в Hetzner Cloud: DHCP выдаёт гостю 203.0.113.10/32 и шлюз
           172.31.1.1 вне этой подсети, клиенты 198.51.100.x приходят через шлюз
  ipv6     lan и маршрутизатор IPv6 fe80::1: объявляет сеть 2001:db8:1::/64
           (SLAAC), отвечает на NDP за любой адрес, кроме адресов гостя
"""

import collections
import os
import random
import socket
import ssl
import struct
import subprocess
import sys
import time

GUEST_PORT = 8080
MODES = {
    # адрес гостя, префикс адресов клиентов, параметры DHCP (адрес, маска, шлюз)
    "lan": ("10.0.2.15", "10.0.2.", None),
    "ipv6": ("10.0.2.15", "10.0.2.", None),
    "hetzner": ("203.0.113.10", "198.51.100.", ("203.0.113.10", "255.255.255.255", "172.31.1.1")),
}
LAB_MAC = bytes.fromhex("525400abcdef")
ETH_IP, ETH_ARP, ETH_IP6 = 0x0800, 0x0806, 0x86DD
ROUTER6, PREFIX6 = "fe80::1", "2001:db8:1::"
# Маршрутизатор узкого звена (pmtu) для IPv4.
ROUTER4 = "192.0.2.254"
SYN, ACK, FIN, RST, PSH = 0x02, 0x10, 0x01, 0x04, 0x08


def checksum(data):
    if len(data) % 2:
        data += b"\0"
    s = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return ~s & 0xFFFF


def ip_header(src, dst, proto, payload_len):
    hdr = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + payload_len, random.randrange(65536),
                      0x4000, 64, proto, 0, socket.inet_aton(src), socket.inet_aton(dst))
    return hdr[:10] + struct.pack("!H", checksum(hdr)) + hdr[12:]


def addr(a):
    """Адрес IPv4 или IPv6 байтами."""
    return socket.inet_pton(socket.AF_INET6 if ":" in a else socket.AF_INET, a)


def ip6_header(src, dst, proto, payload_len, hops=64):
    return struct.pack("!IHBB", 0x60000000, payload_len, proto, hops) + addr(src) + addr(dst)


def l4_checksum(src, dst, proto, data):
    """Сумма с псевдозаголовком IPv4 или IPv6."""
    tail = struct.pack("!IHBB", len(data), 0, 0, proto) if ":" in src else struct.pack("!BBH", 0, proto, len(data))
    return checksum(addr(src) + addr(dst) + tail + data)


class Lab:
    def __init__(self, mode, listen_port, qemu_port):
        self.mode = mode
        self.guest_ip, self.client_prefix, self.dhcp = MODES[mode]
        self.dhcp_done = False
        # Сценарий dhcp: задержка ответов от первого DISCOVER, срок аренды,
        # новый адрес (NAK на продление), что и когда выдано.
        self.dhcp_delay = 0.0
        self.dhcp_first = None
        self.dhcp_lease = 86400
        self.dhcp_renumber = None
        self.dhcp_requests = 0
        self.dhcp_acks = []  # (время, адрес)
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", listen_port))
        self.qemu = ("127.0.0.1", qemu_port)
        self.guest_mac = None
        self.conns = {}  # (наш ip, наш порт) -> Conn
        self.icmp_replies = []
        # IPv6: адреса гостя (за них стенд по NDP не отвечает), запросы
        # маршрутизатора и ответы соседа от гостя.
        self.guest6 = set()
        self.solicits = 0
        self.adverts = []
        self.router6 = mode == "ipv6"
        # Сервер DHCPv6 (dhcp6): None — его нет, и маршрутизатор раздаёт сеть
        # сам. Адрес, сроки (T1, T2, желательный, полный), молчит ли, порча
        # ответа; что прислал гость: (время, тип сообщения).
        self.dhcp6 = None
        self.dhcp6_log = []
        self.next_port = 40000
        # Выбрасывать каждый N-й сегмент гостя с данными (0 — без потерь).
        self.drop_every = 0
        self.data_segments = self.dropped = 0
        # Соединения гостя к собеседнику стенда (keepalive): порт гостя -> Passive.
        self.passive = {}
        # Узкое звено (pmtu): пакеты TCP гостя длиннее — отброшены, гостю —
        # ICMP от маршрутизатора (0 — звена нет). Наибольший пропущенный пакет
        # TCP гостя и число отправленных сообщений — по семействам.
        self.link_mtu = {4: 0, 6: 0}
        self.max_tcp = {4: 0, 6: 0}
        self.too_big = {4: 0, 6: 0}
        # ICMP по дороге режут: звено отбрасывает молча.
        self.link_silent = False

    def send_frame(self, ethertype, payload):
        dst = self.guest_mac or b"\xff" * 6
        self.sock.sendto(dst + LAB_MAC + struct.pack("!H", ethertype) + payload, self.qemu)

    def client(self, n):
        """Адрес клиента `n`; дальше 255 — из сети для замеров 198.18.0.0/15."""
        return f"{self.client_prefix}{n}" if n < 256 else f"198.18.{n >> 8}.{n & 255}"

    def send_ip(self, src, proto, payload, dst=None):
        dst = dst or self.guest_ip
        if ":" in src:
            self.send_frame(ETH_IP6, ip6_header(src, dst, proto, len(payload)) + payload)
            return
        self.send_frame(ETH_IP, ip_header(src, dst, proto, len(payload)) + payload)

    def send_icmp6(self, src, dst, body, hops=255):
        body = body[:2] + struct.pack("!H", l4_checksum(src, dst, 58, body[:2] + b"\0\0" + body[4:])) + body[4:]
        self.send_frame(ETH_IP6, ip6_header(src, dst, 58, len(body), hops) + body)

    def router_advert(self, lifetime=1800):
        # Предел переходов 64, срок; MAC маршрутизатора; сеть /64: на канале
        # и для автонастройки (L, A), сроки сутки и четыре часа.
        # С сервером DHCPv6 — флаг M, а сеть не для автонастройки (только L).
        managed, prefix = (0x80, 0x80) if self.dhcp6 else (0, 0xC0)
        self.send_icmp6(ROUTER6, "ff02::1", struct.pack("!BBHBBHII", 134, 0, 0, 64, managed, lifetime, 0, 0)
                        + bytes([1, 1]) + LAB_MAC
                        + struct.pack("!BBBBIII", 3, 4, 64, prefix, 86400, 14400, 0) + addr(PREFIX6))

    def solicit(self, target, hops=255):
        """Спрашивает MAC адреса `target` у гостя (NDP)."""
        group = addr("ff02::1:ff00:0")[:13] + addr(target)[13:]
        self.send_icmp6(ROUTER6, socket.inet_ntop(socket.AF_INET6, group),
                        struct.pack("!BBHI", 135, 0, 0, 0) + addr(target) + bytes([1, 1]) + LAB_MAC, hops)

    def handle_ip6(self, src_mac, packet):
        if len(packet) < 40:
            return
        proto, body = packet[6], packet[40:40 + struct.unpack("!H", packet[4:6])[0]]
        src, dst = (socket.inet_ntop(socket.AF_INET6, packet[i:i + 16]) for i in (8, 24))
        self.guest_mac = src_mac
        if proto == 6 and self.narrow(6, packet[:40 + len(body)]):
            return
        if proto == 6:
            self.handle_tcp(dst, body)
        elif proto == 17 and body[2:4] == struct.pack("!H", 547):
            if self.dhcp6 and dst == "ff02::1:2":
                self.handle_dhcp6(src, body)
        elif proto == 58 and body[:1] == b"\x85":  # запрос маршрутизатора
            self.solicits += 1
            if self.router6:
                self.router_advert()
        elif proto == 58 and body[:1] == b"\x87" and len(body) >= 24:  # запрос соседа
            target = socket.inet_ntop(socket.AF_INET6, body[8:24])
            if target not in self.guest6:
                self.send_icmp6(target, src, struct.pack("!BBHI", 136, 0, 0, 0x60000000) + body[8:24]
                                + bytes([2, 1]) + LAB_MAC)
        elif proto == 58 and body[:1] == b"\x88" and len(body) >= 24:
            self.adverts.append((socket.inet_ntop(socket.AF_INET6, body[8:24]), body[-6:]))
        elif proto == 58 and body[:1] == b"\x81":
            self.icmp_replies.append((dst, struct.unpack("!HH", body[4:8])))

    def handle_dhcp6(self, guest, body):
        """Отвечает на Solicit, Request, Renew и Rebind (UDP 546 → 547)."""
        if l4_checksum(guest, "ff02::1:2", 17, body) not in (0, 0xFFFF):
            return
        msg, server = body[8:], self.dhcp6
        kind, options, i = msg[0], {}, 4
        while i + 4 <= len(msg):
            code, size = struct.unpack("!HH", msg[i:i + 4])
            options[code] = msg[i + 4:i + 4 + size]
            i += 4 + size
        self.dhcp6_log.append((time.monotonic(), kind))
        if server["mute"] or kind not in (1, 3, 5, 6):
            return

        def option(code, data):
            return struct.pack("!HH", code, len(data)) + data
        t1, t2, preferred, valid = server["times"]
        lease = option(5, addr(server["address"]) + struct.pack("!II", preferred, valid))
        reply = (bytes([2 if kind == 1 else 7]) + msg[1:4] + option(1, options[1]) + option(2, b"\0\3\0\1" + LAB_MAC)
                 + option(3, options[3][:4] + struct.pack("!II", t1, t2) + lease) + option(23, addr("2001:db8:1::53")))
        for source, data in server["spoil"](guest, reply) + [(ROUTER6, reply)]:
            udp = struct.pack("!HHHH", 547, 546, 8 + len(data), 0) + data
            udp = udp[:6] + struct.pack("!H", l4_checksum(source, guest, 17, udp) or 0xFFFF) + udp[8:]
            self.send_ip(source, 17, udp, guest)

    def handle_dhcp(self, body):
        """Отвечает на DISCOVER и REQUEST гостя (UDP 68 → 67)."""
        msg = body[8:]
        if not self.dhcp or len(msg) < 240 or msg[236:240] != b"\x63\x82\x53\x63":
            return
        xid, chaddr = msg[4:8], msg[28:34]
        options, i, kind = msg[240:], 0, None
        while i < len(options) and options[i] != 255:
            if options[i] == 0:
                i += 1
                continue
            if options[i] == 53:
                kind = options[i + 2]
            i += 2 + options[i + 1]
        reply_kind = {1: 2, 3: 5}.get(kind)  # DISCOVER → OFFER, REQUEST → ACK
        if not reply_kind:
            return
        now = time.monotonic()
        if self.dhcp_first is None:
            self.dhcp_first = now
        self.dhcp_requests += 1
        if now - self.dhcp_first < self.dhcp_delay:
            return
        addr, mask, router = self.dhcp
        if reply_kind == 5 and self.dhcp_renumber:
            # Продление старого адреса: NAK, дальше — новый адрес.
            nak = struct.pack("!BBBB4sHH4s4s4s4s16s64s128s", 2, 1, 6, 0, xid, 0, 0x8000,
                              b"\0" * 4, b"\0" * 4, b"\0" * 4, b"\0" * 4,
                              chaddr + b"\0" * 10, b"", b"")
            nak += (b"\x63\x82\x53\x63" + bytes([53, 1, 6]) + bytes([54, 4])
                    + socket.inet_aton(router) + b"\xff")
            self.send_ip(router, 17, struct.pack("!HHHH", 67, 68, 8 + len(nak), 0) + nak,
                         dst="255.255.255.255")
            self.dhcp = (self.dhcp_renumber, mask, router)
            self.dhcp_renumber = None
            self.dhcp_lease = 86400
            return
        bootp = struct.pack("!BBBB4sHH4s4s4s4s16s64s128s", 2, 1, 6, 0, xid, 0, 0x8000,
                            b"\0" * 4, socket.inet_aton(addr), socket.inet_aton(router), b"\0" * 4,
                            chaddr + b"\0" * 10, b"", b"")
        opts = (b"\x63\x82\x53\x63" + bytes([53, 1, reply_kind])
                + bytes([54, 4]) + socket.inet_aton(router)
                + bytes([51, 4]) + struct.pack("!I", self.dhcp_lease)
                + bytes([1, 4]) + socket.inet_aton(mask)
                + bytes([3, 4]) + socket.inet_aton(router)
                # Опция 121 (classless static routes), как у Hetzner: шлюз на канале
                # и маршрут по умолчанию через него. Клиент smoltcp её не читает,
                # шлюз берёт из опции 3; важно, что ответ с ней не отвергается.
                + bytes([121, 14, 32]) + socket.inet_aton(router) + b"\0\0\0\0"
                + bytes([0]) + socket.inet_aton(router)
                + b"\xff")
        payload = bootp + opts
        udp = struct.pack("!HHHH", 67, 68, 8 + len(payload), 0) + payload
        self.send_ip(router, 17, udp, dst="255.255.255.255")
        if reply_kind == 5:
            self.dhcp_done = True
            self.dhcp_acks.append((now, addr))

    def pump(self, seconds):
        """Обрабатывает кадры гостя `seconds` секунд."""
        deadline = time.monotonic() + seconds
        while True:
            left = deadline - time.monotonic()
            if left <= 0:
                return
            self.sock.settimeout(left)
            try:
                frame, _ = self.sock.recvfrom(4096)
            except socket.timeout:
                return
            self.handle(frame)

    def pump_until(self, cond, seconds):
        """Обрабатывает кадры, пока не выполнится `cond` (проверка после каждого кадра)."""
        deadline = time.monotonic() + seconds
        while not cond():
            left = deadline - time.monotonic()
            if left <= 0:
                return False
            self.sock.settimeout(left)
            try:
                frame, _ = self.sock.recvfrom(4096)
            except socket.timeout:
                return cond()
            self.handle(frame)
        return True

    def handle(self, frame):
        if len(frame) < 14:
            return
        src_mac, ethertype, payload = frame[6:12], struct.unpack("!H", frame[12:14])[0], frame[14:]
        if ethertype == ETH_ARP and len(payload) >= 28:
            op = struct.unpack("!H", payload[6:8])[0]
            sha, spa, tpa = payload[8:14], payload[14:18], payload[24:28]
            if op == 1 and socket.inet_ntoa(tpa) != self.guest_ip:
                self.guest_mac = sha
                reply = struct.pack("!HHBBH", 1, ETH_IP, 6, 4, 2) + LAB_MAC + tpa + sha + spa
                self.send_frame(ETH_ARP, reply)
            return
        if ethertype == ETH_IP6:
            self.handle_ip6(src_mac, payload)
            return
        if ethertype != ETH_IP or len(payload) < 20:
            return
        self.guest_mac = src_mac
        ihl = (payload[0] & 0x0F) * 4
        proto = payload[9]
        dst = socket.inet_ntoa(payload[16:20])
        body = payload[ihl:struct.unpack("!H", payload[2:4])[0]]
        if proto == 17 and len(body) >= 8 and struct.unpack("!H", body[2:4])[0] == 67:
            self.handle_dhcp(body)
        elif proto == 1 and body[:1] == b"\x00":  # эхо-ответ
            self.icmp_replies.append((dst, struct.unpack("!HH", body[4:8])))
        elif proto == 6 and not self.narrow(4, payload[:struct.unpack("!H", payload[2:4])[0]]):
            self.handle_tcp(dst, body)

    def narrow(self, family, packet):
        """Узкое звено: пакет TCP гостя длиннее MTU — отбросить и ответить
        гостю ICMP о MTU пути (как маршрутизатор). True — пакет не прошёл."""
        mtu = self.link_mtu[family]
        if not mtu or len(packet) <= mtu:
            self.max_tcp[family] = max(self.max_tcp[family], len(packet))
            return False
        self.too_big[family] += 1
        if self.link_silent:
            return True
        if family == 4:
            # Тип 3, код 4, MTU следующего звена; заголовок IP и 8 байт TCP.
            ihl = (packet[0] & 0x0F) * 4
            body = struct.pack("!BBHHH", 3, 4, 0, 0, mtu) + packet[:ihl + 8]
            body = body[:2] + struct.pack("!H", checksum(body)) + body[4:]
            self.send_ip(ROUTER4, 1, body, socket.inet_ntoa(packet[12:16]))
        else:
            # Тип 2, MTU; вложенный пакет — сколько помещается в 1280.
            src = socket.inet_ntop(socket.AF_INET6, packet[8:24])
            self.send_icmp6(ROUTER6, src, struct.pack("!BBHI", 2, 0, 0, mtu) + packet[:1280 - 48], 64)
        return True

    def handle_tcp(self, dst, body):
        if len(body) < 20:
            return
        sport, dport, seq, ack, off, flags, window = struct.unpack("!HHIIBBH", body[:16])
        if (dst, dport) == (PEER, PEER_PORT):
            payload = body[(off >> 4) * 4:]
            peer = self.passive.get(sport)
            if peer is None and flags & SYN and not flags & ACK:
                self.passive[sport] = Passive(self, sport, seq)
            elif peer is not None:
                peer.segment(seq, flags, payload)
            return
        conn = self.conns.get((dst, dport))
        if conn:
            conn.peer_window = window
            payload = body[(off >> 4) * 4:]
            if payload and self.drop_every:
                self.data_segments += 1
                if self.data_segments % self.drop_every == 0:
                    self.dropped += 1
                    conn.record(flags, seq, len(payload), False)
                    return
            conn.record(flags, seq, len(payload), True)
            conn.options = body[20:(off >> 4) * 4]
            if flags & SYN:
                conn.syn_options = conn.options
            conn.segment(seq, ack, flags, payload)

    def ping(self, src, count, dst=None, wait=1.0):
        before = len(self.icmp_replies)
        ident = random.randrange(65536)
        for seq in range(count):
            if ":" in src:
                self.send_icmp6(src, dst, struct.pack("!BBHHH", 128, 0, 0, ident, seq) + b"wsos-ping" * 4, 64)
                continue
            echo = struct.pack("!BBHHH", 8, 0, 0, ident, seq) + b"wsos-ping" * 4
            echo = echo[:2] + struct.pack("!H", checksum(echo)) + echo[4:]
            self.send_ip(src, 1, echo, dst)
        self.pump(wait)
        return len(self.icmp_replies) - before

    def conn(self, src, window=65535, dport=None, dst=None):
        self.next_port += 1
        conn = Conn(self, src, self.next_port, window, dport or GUEST_PORT, dst)
        self.conns[(src, self.next_port)] = conn
        return conn


class Conn:
    def __init__(self, lab, src, port, window, dport=None, dst=None):
        self.dst = dst or lab.guest_ip
        self.lab, self.src, self.port, self.window = lab, src, port, window
        self.dport = dport or GUEST_PORT
        self.seq = random.randrange(1 << 32)
        self.rcv_nxt = None
        self.isn = None
        self.data = bytearray()
        self.established = self.reset = self.fin = False
        self.hold_acks = False  # медленный читатель подтверждает сам (ack_pending)
        # Сегменты не по порядку (seq -> данные), как держит их любой
        # современный стек; SACK стенд не шлёт.
        self.ooo = {}
        # Последние сегменты гостя: (время, флаги, смещение, длина, дошёл ли,
        # сколько уже принято) — печатаются при сбросе посреди ответа.
        self.trace = collections.deque(maxlen=60)

    def record(self, flags, seq, length, passed):
        if self.isn is not None:
            base = self.isn + 1
            self.trace.append((time.monotonic(), flags, (seq - base) & 0xFFFFFFFF, length, passed,
                               (self.rcv_nxt - base) & 0xFFFFFFFF))

    def print_trace(self, t0):
        for t, flags, at, size, passed, got in self.trace:
            print(f"       {t - t0:8.3f} с: флаги {flags:#04x}, байты {at}+{size}"
                  f"{'' if passed else ' ВЫБРОШЕН'}, принято {got}")

    def send_tcp(self, flags, payload=b"", options=b""):
        off = (20 + len(options)) // 4
        ack = self.rcv_nxt if self.rcv_nxt is not None else 0
        hdr = struct.pack("!HHIIBBHHH", self.port, self.dport, self.seq, ack, off << 4, flags,
                          self.window, 0, 0) + options
        csum = l4_checksum(self.src, self.dst, 6, hdr + payload)
        hdr = hdr[:16] + struct.pack("!H", csum) + hdr[18:]
        self.lab.send_ip(self.src, 6, hdr + payload, self.dst)

    def syn(self):
        self.send_tcp(SYN, options=struct.pack("!BBH", 2, 4, 1440 if ":" in self.src else 1460))
        self.seq = (self.seq + 1) & 0xFFFFFFFF

    def connect(self, timeout=3.0):
        """Полное рукопожатие. True — соединение установлено."""
        self.syn()
        if not self.lab.pump_until(lambda: self.rcv_nxt is not None or self.reset, timeout):
            return False
        if self.reset:
            return False
        self.send_tcp(ACK)
        self.established = True
        # Гость может сбросить соединение сразу после установки (лимит на IP).
        self.lab.pump(0.3)
        return not self.reset

    def segment(self, seq, ack, flags, payload):
        if flags & RST:
            self.reset = True
            return
        if flags & SYN and flags & ACK:
            self.isn = seq
            self.rcv_nxt = (seq + 1) & 0xFFFFFFFF
            return
        if self.rcv_nxt is None:
            # Ответ на SYN — ACK чужого номера: сервер помнит прежнее соединение
            # с этого порта. Как любой стек (RFC 9293, 3.10.7.3) — RST с этим
            # номером; следующий SYN откроет новое.
            if flags & ACK and ack != self.seq:
                keep, self.seq = self.seq, ack
                self.send_tcp(RST)
                self.seq = keep
            return
        if payload and seq == self.rcv_nxt:
            self.data += payload
            self.rcv_nxt = (self.rcv_nxt + len(payload)) & 0xFFFFFFFF
            while self.ooo:
                # Отложенные сегменты, ставшие следующими (или уже частично принятые).
                nxt = None
                for s in list(self.ooo):
                    off = (self.rcv_nxt - s) & 0xFFFFFFFF
                    if off < 1 << 31:
                        piece = self.ooo.pop(s)
                        if off < len(piece):
                            nxt = piece[off:]
                            break
                if nxt is None:
                    break
                self.data += nxt
                self.rcv_nxt = (self.rcv_nxt + len(nxt)) & 0xFFFFFFFF
        elif payload and 0 < (seq - self.rcv_nxt) & 0xFFFFFFFF < 1 << 30:
            self.ooo.setdefault(seq, payload)
        if flags & FIN and (seq + len(payload)) & 0xFFFFFFFF == self.rcv_nxt:
            self.rcv_nxt = (self.rcv_nxt + 1) & 0xFFFFFFFF
            self.fin = True
        if (payload or flags & FIN) and not self.hold_acks:
            self.send_tcp(ACK)

    def send(self, data):
        self.send_tcp(PSH | ACK, data)
        self.seq = (self.seq + len(data)) & 0xFFFFFFFF

    def begin(self, path, host="wsos", extra=""):
        """Отправляет GET; ответ — `result(start)`."""
        start = len(self.data)
        self.send(f"GET {path} HTTP/1.1\r\nHost: {host}\r\n{extra}\r\n".encode())
        return start

    def complete(self, start):
        raw = bytes(self.data[start:])
        if b"\r\n\r\n" not in raw:
            return self.reset
        head, body = raw.split(b"\r\n\r\n", 1)
        length = 0
        for line in head.split(b"\r\n")[1:]:
            name, _, value = line.partition(b":")
            if name.strip().lower() == b"content-length":
                length = int(value)
        return len(body) >= length

    def result(self, start):
        """(код, заголовки, тело) или None (сброс, ответа нет)."""
        if self.reset or not self.complete(start):
            return None
        head, body = bytes(self.data[start:]).split(b"\r\n\r\n", 1)
        lines = head.decode().split("\r\n")
        headers = {k.strip().lower(): v.strip() for k, _, v in (l.partition(":") for l in lines[1:])}
        return int(lines[0].split()[1]), headers, body

    def request(self, path, timeout=5.0):
        """GET в этом соединении; возвращает (код, заголовки, тело) или None."""
        start = self.begin(path)
        if not self.lab.pump_until(lambda: self.complete(start), timeout) or self.reset:
            return None
        return self.result(start)

    def close(self):
        if self.established and not self.reset:
            self.send_tcp(RST | ACK)
        self.lab.conns.pop((self.src, self.port), None)


# Собеседник стенда для исходящих соединений гостя (keepalive).
PEER, PEER_PORT = "198.51.100.200", 5432
# WSOS_TCP_UNACKED_S сборки в tools/test-keepalive.sh.
UNACKED_S = 15


class Passive:
    """Сервер стенда, к которому подключается гость: принимает соединение,
    отвечает на данные и пробы keep-alive, пока `alive`; затем молчит, как
    собеседник, пропавший без FIN (перезагрузка хоста, NAT забыл)."""

    def __init__(self, lab, guest_port, isn):
        self.lab, self.gport = lab, guest_port
        self.seq = random.randrange(1 << 32)
        self.rcv_nxt = (isn + 1) & 0xFFFFFFFF
        self.alive = True
        self.deaf = False  # отвечает, но данные не подтверждает
        self.probes = 0
        self.reset = False
        self.send(SYN | ACK, struct.pack("!BBH", 2, 4, 1460))
        self.seq = (self.seq + 1) & 0xFFFFFFFF

    def send(self, flags, options=b""):
        off = (20 + len(options)) // 4
        hdr = struct.pack("!HHIIBBHHH", PEER_PORT, self.gport, self.seq, self.rcv_nxt, off << 4, flags,
                          65535, 0, 0) + options
        csum = l4_checksum(PEER, self.lab.guest_ip, 6, hdr)
        hdr = hdr[:16] + struct.pack("!H", csum) + hdr[18:]
        self.lab.send_ip(PEER, 6, hdr, self.lab.guest_ip)

    def segment(self, seq, flags, payload):
        if not self.alive:
            return  # обрыв: до собеседника не доходит и RST
        if flags & RST:
            self.reset = seq == self.rcv_nxt
            return
        # Проба smoltcp: байт 0 с номером на единицу меньше ожидаемого.
        if len(payload) == 1 and seq == (self.rcv_nxt - 1) & 0xFFFFFFFF:
            self.probes += 1
            self.send(ACK)
            return
        if self.deaf:
            self.send(ACK)
            return
        if payload and seq == self.rcv_nxt:
            self.rcv_nxt = (self.rcv_nxt + len(payload)) & 0xFFFFFFFF
        if flags & FIN:
            self.rcv_nxt = (self.rcv_nxt + 1) & 0xFFFFFFFF
        if payload or flags & FIN:
            self.send(ACK)


def keepalive(lab):
    """Т1: программа (userland/js/keepalive.js) открывает два соединения к
    собеседнику стенда: «a» — с `setKeepAlive(true, 2000)`, «b» — без
    настроек. Собеседник «a» пропадает молча: соединение закрывается за
    срок keep-alive, а не висит. «b» получает пробу по умолчанию (60 с
    простоя) и, раз собеседник отвечает, остаётся открытым."""
    failures = 0

    def check(cond, ok_text, fail_text):
        nonlocal failures
        print(f"{'ok  ' if cond else 'FAIL'} keepalive ({lab.mode}): {ok_text if cond else fail_text}")
        failures += not cond

    def ask(path):
        for _ in range(5):
            c = lab.conn(lab.client(60), dport=3000)
            r = c.request(path) if c.connect() else None
            c.close()
            if r and r[0] == 200:
                return r[2].decode().strip()
            lab.pump(0.5)
        return None

    if not wait_guest(lab, lab.client(60), lab.guest_ip, dport=3000, path="/"):
        print(f"FAIL keepalive ({lab.mode}): гость не отвечает")
        return 1
    for name, keep in (("a", "&keep=2"), ("b", "")):
        ask(f"/open?id={name}&host={PEER}&port={PEER_PORT}{keep}")
        lab.pump_until(lambda: len(lab.passive) >= (1 if name == "a" else 2), 10)
        lab.pump(1.0)
    if len(lab.passive) != 2 or not all(ask(f"/state?id={n}").startswith("open") for n in "ab"):
        print(f"FAIL keepalive ({lab.mode}): соединения не открылись: {ask('/state?id=a')}, {ask('/state?id=b')}")
        return 1
    a, b = list(lab.passive.values())[:2]
    lab.pump(6.0)
    check(a.probes > 0 and b.probes == 0,
          f"setKeepAlive(true, 2000): пробы через 2 с простоя ({a.probes}), без него за 6 с — нет",
          f"пробы: {a.probes} и {b.probes}")
    a.alive = False
    t0 = time.monotonic()
    state = None
    while time.monotonic() - t0 < 90:
        lab.pump(2.0)
        state = ask("/state?id=a")
        if state and state.startswith("closed"):
            break
    gone = time.monotonic() - t0
    check(bool(state and state.startswith("closed")),
          f"собеседник пропал без FIN — соединение закрыто через {gone:.0f} с ({state})",
          f"соединение к пропавшему собеседнику не закрылось за {gone:.0f} с: {state}")
    check(bool(state and "ETIMEDOUT" in state), "программа узнала причину: ETIMEDOUT", f"вместо ETIMEDOUT — {state}")
    # Связь вернулась: собеседник ещё держит соединение и должен узнать о конце.
    a.alive, t0 = True, time.monotonic()
    lab.pump_until(lambda: a.reset, 45)
    check(a.reset, f"связь вернулась — собеседник получил RST точным номером через {time.monotonic() - t0:.0f} с",
          "собеседник так и держит брошенное соединение: RST не пришёл")
    lab.pump_until(lambda: b.probes > 0, 90)
    check(b.probes > 0 and ask("/state?id=b").startswith("open"),
          f"по умолчанию (без setKeepAlive): проба после 60 с простоя, собеседник ответил — открыто",
          f"по умолчанию: проб {b.probes}, состояние {ask('/state?id=b')}")
    # «b» на связи, но данные программы не подтверждает: каждую секунду
    # повторяет прежний ACK. Молчащим его не назвать, срок keep-alive не
    # истекает; рвёт срок данных без подтверждения.
    b.deaf = True
    ask("/send?id=b")
    t0, state = time.monotonic(), None
    while time.monotonic() - t0 < UNACKED_S * 5:
        lab.pump(1.0)
        b.send(ACK)
        state = ask("/state?id=b")
        if state and state.startswith("closed"):
            break
    gone = time.monotonic() - t0
    check(bool(state and state.startswith("closed") and "ETIMEDOUT" in state) and gone > UNACKED_S / 2,
          f"собеседник отвечает, но данные не подтверждает — соединение закрыто через {gone:.0f} с ({state})",
          f"данные без подтверждения держат соединение: {state} через {gone:.0f} с")
    return failures


def h2frame(kind, flags, sid, payload=b""):
    return len(payload).to_bytes(3, "big") + bytes([kind, flags]) + sid.to_bytes(4, "big") + payload


class TlsH2:
    """Клиент HTTP/2 поверх TLS поверх TCP стенда (`ssl.MemoryBIO`): поток
    HTTP/2 с адреса клиента стенда до терминатора wsos-tls в госте."""

    ALPN = "h2"

    def __init__(self, lab, src, port=443, sni="wsos.test"):
        self.lab, self.tcp = lab, lab.conn(src, dport=port)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        ctx.set_alpn_protocols([self.ALPN])
        self.inc, self.outb = ssl.MemoryBIO(), ssl.MemoryBIO()
        self.tls = ctx.wrap_bio(self.inc, self.outb, server_hostname=sni)
        self.fed, self.buf, self.authority = 0, b"", sni
        self.status, self.ended = {}, set()

    def flush(self):
        # Сегменты не больше MSS: кадр Ethernet гостя — до 1514 байт.
        data = self.outb.read()
        for i in range(0, len(data), 1400):
            self.tcp.send(data[i:i + 1400])

    def feed(self):
        new = bytes(self.tcp.data[self.fed:])
        self.fed += len(new)
        if new:
            self.inc.write(new)

    def handshake(self, timeout=60.0):
        if not self.tcp.connect(5.0):
            return False
        deadline = time.monotonic() + timeout
        while True:
            try:
                self.tls.do_handshake()
                break
            except ssl.SSLWantReadError:
                self.flush()
                ok = self.lab.pump_until(lambda: len(self.tcp.data) > self.fed or self.tcp.reset or self.tcp.fin,
                                         deadline - time.monotonic())
                if not ok or self.tcp.reset or len(self.tcp.data) == self.fed:
                    return False
                self.feed()
            except ssl.SSLError:
                return False
        return self.tls.selected_alpn_protocol() == self.ALPN

    def connect(self, timeout=60.0):
        if not self.handshake(timeout):
            return False
        # Окно соединения — 16 МиБ: ответы не ждут WINDOW_UPDATE.
        self.write(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" + h2frame(4, 0, 0)
                   + h2frame(8, 0, 0, struct.pack("!I", 1 << 24)))
        return True

    def write(self, data):
        self.tls.write(data)
        self.flush()

    def get(self, sid, path):
        # :method GET, :scheme https — из статической таблицы; :path и
        # :authority — литералы с именем из таблицы (индексы 4 и 1).
        block = b"\x82\x87" + bytes([4, len(path)]) + path.encode() + bytes([1, len(self.authority)]) + self.authority.encode()
        self.write(h2frame(1, 5, sid, block))

    def poll(self):
        """Разбирает пришедшее; статусы ответов — в `status`, законченные
        потоки — в `ended`."""
        self.feed()
        while True:
            try:
                d = self.tls.read(65536)
            except (ssl.SSLWantReadError, ssl.SSLZeroReturnError):
                break
            except ssl.SSLError:
                break
            if not d:
                break
            self.buf += d
        while len(self.buf) >= 9 and len(self.buf) >= 9 + int.from_bytes(self.buf[:3], "big"):
            n = int.from_bytes(self.buf[:3], "big")
            kind, flags, sid = self.buf[3], self.buf[4], int.from_bytes(self.buf[5:9], "big") & 0x7FFFFFFF
            p, self.buf = self.buf[9:9 + n], self.buf[9 + n:]
            if kind == 4 and not flags & 1:
                self.write(h2frame(4, 1, 0))
            elif kind == 1 and sid not in self.status:
                b = p[0] if p else 0
                if b & 0x80:
                    self.status[sid] = {8: 200, 9: 204, 10: 206, 11: 304, 12: 400, 13: 404, 14: 500}.get(b & 0x7F)
                elif b == 0x08:
                    self.status[sid] = int(p[2:2 + p[1]])
            elif kind == 0 and p:
                self.write(h2frame(8, 0, sid, struct.pack("!I", len(p))))
            elif kind == 3:
                self.status.setdefault(sid, "RST")
                self.ended.add(sid)
            elif kind == 7:
                self.status.setdefault(0, "GOAWAY")
            if kind in (0, 1) and flags & 1:
                self.ended.add(sid)


class TlsH1(TlsH2):
    """Клиент HTTP/1.1 поверх TLS: запросы по одному в соединении keep-alive."""

    ALPN = "http/1.1"
    connect = TlsH2.handshake

    def step(self):
        """Рукопожатие без ожидания: True — закончено."""
        if self.tcp.rcv_nxt is None or self.gone():
            return False
        if not self.tcp.established:
            self.tcp.send_tcp(ACK)
            self.tcp.established = True
        self.feed()
        try:
            self.tls.do_handshake()
        except ssl.SSLWantReadError:
            return False
        finally:
            self.flush()
        return True

    def begin(self, path):
        self.read()
        self.buf = b""
        self.write(f"GET {path} HTTP/1.1\r\nHost: {self.authority}\r\n\r\n".encode())

    def read(self):
        """Расшифровывает пришедшее в `buf`."""
        self.feed()
        try:
            while d := self.tls.read(65536):
                self.buf += d
        except ssl.SSLError:
            pass
        return self.buf

    def gone(self):
        return self.tcp.reset or self.tcp.fin

    def get(self, path, timeout=30.0):
        """Код ответа или None."""
        self.begin(path)
        self.lab.pump_until(lambda: b"\r\n\r\n" in self.read() or self.gone(), timeout)
        return int(self.buf.split()[1]) if b"\r\n\r\n" in self.buf else None


def metrics(lab):
    conn = lab.conn(lab.client(250))
    if not conn.connect():
        return {}
    resp = conn.request("/metrics")
    conn.close()
    if not resp:
        return {}
    out = {}
    for line in resp[2].decode().splitlines():
        name, _, value = line.partition(" ")
        if value.isdigit():
            out[name] = int(value)
    return out


def guard(lab):
    failures = 0

    def check(cond, ok_text, fail_text):
        nonlocal failures
        if cond:
            print(f"ok   guard ({lab.mode}): {ok_text}")
        else:
            print(f"FAIL guard ({lab.mode}): {fail_text}")
            failures += 1

    # Дождаться гостя: первый запрос.
    # BIOS читает ramdisk в QEMU без KVM около 100 с.
    healthy = False
    for _ in range(150):
        c = lab.conn(lab.client(250))
        if c.connect(1.0):
            r = c.request("/healthz")
            c.close()
            if r and r[0] == 200:
                healthy = True
                break
        lab.pump(1.0)
    if not healthy:
        print(f"FAIL guard ({lab.mode}): гость не ответил на /healthz")
        return 1
    base = metrics(lab)

    c = lab.conn(lab.client(249))
    r = c.request("/") if c.connect() else None
    c.close()
    check(r and r[0] == 200 and b"<html" in r[2].lower(), "сайт: GET / отдаёт страницу",
          f"сайт: GET / ответил {r[0] if r else 'ничего'}")

    # Начальные номера TCP (RFC 6528, находка 15): SYN, номер из SYN-ACK, RST.
    # Для той же четвёрки номер растёт по таймеру (шаг 4 мкс), для другого
    # порта клиента — не связан с прежним.
    def isn_of(port):
        c = Conn(lab, lab.client(249), port, 65535)
        lab.conns[(c.src, port)] = c
        c.syn()
        lab.pump_until(lambda: c.isn is not None or c.reset, 3.0)
        if c.isn is not None:
            c.send_tcp(RST)
        lab.pump(0.2)
        return c.isn

    first = isn_of(40000)
    again = isn_of(40000)
    others = [isn_of(40001 + i) for i in range(4)]
    if None in [first, again, *others]:
        check(False, "", f"начальные номера: нет SYN-ACK ({first}, {again}, {others})")
    else:
        step = (again - first) & 0xFFFFFFFF
        far = sum(1 for o in others if min((o - first) & 0xFFFFFFFF, (first - o) & 0xFFFFFFFF) >= 1 << 24)
        check(0 < step < 1 << 22 and far >= 3,
              f"начальные номера: та же четвёрка через 0,2 с — +{step}, другие порты — несвязанные ({far} из 4)",
              f"начальные номера: та же четвёрка +{step} (ожидалось 0 < шаг < 2^22), далёких {far} из 4")

    # 1. Ping: отвечает не больше всплеска, остальное отбрасывает.
    # Сначала одиночный ping: пока ядро не узнало MAC адреса (ARP), smoltcp
    # отбрасывает ответы. Потом пачка; часть её может не попасть даже в буфер
    # сокета — это тоже отказ.
    lab.ping(lab.client(170), 1)
    lab.pump(1.2)
    base = metrics(lab)
    replies = lab.ping(lab.client(170), 50)
    m = metrics(lab)
    replied = m.get("icmp_echo_replied", 0) - base.get("icmp_echo_replied", 0)
    dropped = m.get("icmp_echo_dropped", 0) - base.get("icmp_echo_dropped", 0)
    # Отказ — и icmp_echo_dropped, и переполнение буфера сокета ICMP: с
    # очередью приёма на 256 кадров пачка приходит за один опрос, и большая
    # её часть не доходит до счётчиков. Проверка — по ответам.
    check(5 <= replies <= 12 and replied <= 12,
          f"ping: на 50 запросов {replies} ответов, ядро отбросило {dropped}",
          f"ping: на 50 запросов {replies} ответов, icmp_echo_replied +{replied},"
          f" icmp_echo_dropped +{dropped} (ожидалось 5–12 ответов)")
    # Эхо-запрос с 0.0.0.0: ответить некуда, и попытка роняла ядро на
    # проверке адреса назначения в smoltcp.
    lab.pump(1.2)
    nowhere = lab.ping("0.0.0.0", 3)
    check(nowhere == 0 and lab.ping(lab.client(170), 1) == 1,
          "ping с 0.0.0.0: без ответа, ядро живо",
          f"ping с 0.0.0.0: {nowhere} ответов, затем ядро молчит")
    # Поток с одного адреса не съедает общий бюджет (С14): своё ведро
    # адреса — 5 ответов, общее — 100.
    other = lab.ping(lab.client(172), 3)
    check(other == 3, "ping: другой адрес сразу после потока — 3 ответа из 3",
          f"ping: другой адрес сразу после потока — {other} ответов из 3")
    # И восемь адресов разом тоже: проверка доступности — тоже ping.
    crowd = [lab.client(n) for n in range(173, 181)]
    for src in crowd + [lab.client(181)]:
        lab.ping(src, 1)  # узнать MAC
    lab.pump(1.5)
    # По три, а не всплеск: буфер сокета ICMP — на 16 пакетов.
    many = sum(lab.ping(src, 3, wait=0.03) for src in crowd)
    lone = lab.ping(lab.client(181), 3)
    check(many + lone >= 24 and lone >= 3, f"ping: восемь адресов разом и девятый — {many + lone} ответов из 27",
          f"ping: восемь адресов разом получили {many} ответов, девятый — {lone} из 3")
    lab.pump(1.5)
    check(lab.ping(lab.client(171), 3) == 3, "ping: после паузы снова отвечает",
          "ping: после паузы нет ответа")

    # 2. Лимит соединений на IP: пятое с того же адреса сбрасывается, с другого — нет.
    held = [lab.conn(lab.client(150)) for _ in range(4)]
    opened = sum(c.connect() for c in held)
    fifth = lab.conn(lab.client(150))
    fifth_ok = fifth.connect()
    other = lab.conn(lab.client(151))
    other_ok = other.connect()
    r = other.request("/healthz") if other_ok else None
    m = metrics(lab)
    rejected = m.get("conn_rejected_ip", 0) - base.get("conn_rejected_ip", 0)
    check(opened == 4 and not fifth_ok and r and r[0] == 200 and rejected == 1,
          "лимит на IP: 4 соединения открыты, пятое сброшено, другой адрес обслужен",
          f"лимит на IP: открыто {opened}, пятое {'открыто' if fifth_ok else 'сброшено'},"
          f" другой адрес {r[0] if r else 'не обслужен'}, conn_rejected_ip +{rejected}")
    for c in held + [fifth, other]:
        c.close()
    lab.pump(0.5)

    # 3. Лимит запросов: всплеск 40, дальше 429 с Retry-After.
    c = lab.conn(lab.client(160))
    codes = []
    retry_after = None
    connected, started = c.connect(), time.monotonic()
    # Пока идёт серия, запас пополняется: на медленной машине серия длиннее.
    while connected and codes.count(429) < 10 and len(codes) < 400:
        r = c.request("/healthz")
        if not r:
            break
        codes.append(r[0])
        if r[0] == 429:
            retry_after = r[1].get("retry-after")
    took = time.monotonic() - started
    c.close()
    ok_count, limited = codes.count(200), codes.count(429)
    # Пропущено не меньше всплеска (40) и не больше всплеска плюс пополнение,
    # 20 в секунду, за время серии.
    check(40 <= ok_count <= 41 + 20 * took and limited == 10 and retry_after == "1",
          f"лимит запросов: за {took:.1f} с {ok_count} × 200, {limited} × 429, Retry-After {retry_after}",
          f"лимит запросов: за {took:.1f} с ответов {len(codes)}, 200 × {ok_count}, 429 × {limited},"
          f" Retry-After {retry_after}")
    lab.pump(2.0)
    c = lab.conn(lab.client(160))
    r = c.request("/healthz") if c.connect() else None
    c.close()
    check(r and r[0] == 200, "лимит запросов: через 2 с адрес снова обслуживается",
          f"лимит запросов: через 2 с ответ {r[0] if r else None}")

    # 4. Полуоткрытые соединения (находка 9): SYN без ACK с 20 адресов на
    # пул из 16 сокетов. Полуоткрытых не больше половины пула, лишние
    # сбрасываются с самых давних — честное соединение проходит сразу, а не
    # после тайм-аута рукопожатия.
    # Запись ARP честного клиента освежается перед потоком: с начала
    # сценария могла пройти минута (срок записи у smoltcp), а новый запрос
    # ARP ждал бы за запросами двадцати адресов.
    warm = lab.conn(lab.client(249))
    if warm.connect(2.0):
        warm.request("/healthz")
    warm.close()
    lab.pump(0.3)
    for i in range(20):
        lab.conn(lab.client(100 + i)).syn()
    lab.pump(0.5)
    # Клиент с адресом, который ядро уже знает (ARP): в режиме lan у smoltcp
    # одна пауза в 1 с между запросами ARP на все адреса, и повторы SYN-ACK
    # двадцати новым адресам оттеснили бы ARP нового клиента. На сервере
    # (/32 через шлюз) ARP нужен только для шлюза.
    during = lab.conn(lab.client(249))
    r = during.request("/healthz") if during.connect(2.0) else None
    during.close()
    m = metrics(lab)
    evicted = m.get("syn_evicted", 0) - base.get("syn_evicted", 0)
    dropped = m.get("syn_dropped_full", 0) - base.get("syn_dropped_full", 0)
    # SYN, пришедший, когда все сокеты пула заняты, ядро отбрасывает молча
    # (syn_dropped_full); остальные попадают в пул. Полуоткрытых остаётся не
    # больше 8 — значит, вытеснено не меньше (попавших − 8).
    landed = 20 - dropped
    check(r and r[0] == 200 and landed >= 8 and evicted >= landed - 8,
          f"SYN без ACK с 20 адресов: честное соединение обслужено сразу, в пул {landed},"
          f" syn_evicted +{evicted}, отброшено молча {dropped}",
          f"SYN без ACK: соединение во время потока {r[0] if r else 'не прошло'}"
          f" (сброс {during.reset}, SYN-ACK {during.rcv_nxt is not None}), в пул {landed},"
          f" syn_evicted +{evicted}, отброшено молча {dropped}")
    lab.pump(3.5)

    # 5. Медленный читатель: окно 256 байт, подтверждение раз в 0,5 с (~512 байт/с
    # при минимуме 2 КиБ/с). Сервер сбрасывает соединение после окна проверки.
    c = lab.conn(lab.client(180), window=256)
    start = time.monotonic()
    if c.connect():
        c.hold_acks = True
        c.send(b"GET /BIG.BIN HTTP/1.1\r\nHost: wsos\r\n\r\n")
        while not c.reset and time.monotonic() - start < 40:
            lab.pump(0.5)
            c.send_tcp(ACK)
    elapsed = time.monotonic() - start
    c.close()
    m = metrics(lab)
    slow = m.get("conn_slow", 0) - base.get("conn_slow", 0)
    check(c.reset and slow == 1 and elapsed < 30,
          f"медленный читатель: сброшен через {elapsed:.0f} с, получив {len(c.data)} байт",
          f"медленный читатель: сброс {c.reset} через {elapsed:.0f} с, conn_slow +{slow}")

    # 6. После всего сервер жив и ресурсы на месте.
    lab.pump(3.0)
    m = metrics(lab)
    check(m.get("res_open") == 0 and m.get("conn_queued") == 0,
          "после проверок: res_open=0, очередь пуста",
          f"после проверок: res_open={m.get('res_open')}, conn_queued={m.get('conn_queued')}")
    return failures


APP_PORT = 3000


def open_many(lab, srcs, timeout=10.0):
    """Открывает соединения с `srcs` к порту программы одновременно: SYN всем,
    затем ACK тем, кому пришёл SYN-ACK. Возвращает установленные."""
    conns = [lab.conn(src, dport=APP_PORT) for src in srcs]
    for c in conns:
        c.syn()
    lab.pump_until(lambda: all(c.rcv_nxt is not None or c.reset for c in conns), timeout)
    ok = []
    for c in conns:
        if c.rcv_nxt is not None and not c.reset:
            c.send_tcp(ACK)
            c.established = True
            ok.append(c)
    lab.pump(0.3)
    return [c for c in ok if not c.reset]


def run_parallel(lab, conns, path, timeout):
    """Один GET в каждом соединении одновременно; коды ответов (None — нет)
    и время каждого ответа от начала, с. Адреса разные (`&i=N`): кэш ответов
    входной точки (этап 9) не объединяет их в один запрос к приложению."""
    t0 = time.monotonic()
    starts = [c.begin(f"{path}&i={i}") for i, c in enumerate(conns)]
    done = [None] * len(conns)

    def all_done():
        now = time.monotonic() - t0
        for i, c in enumerate(conns):
            if done[i] is None and (c.reset or c.complete(starts[i])):
                done[i] = now
        return all(d is not None for d in done)

    lab.pump_until(all_done, timeout)
    codes = []
    for c, s in zip(conns, starts):
        r = c.result(s)
        codes.append(r[0] if r else None)
    return codes, done


def fair(lab):
    """Справедливая доля входной точки (этап 4): программа (Bun, load.js) за
    входной точкой, клиенты со своими адресами."""
    failures = 0

    def check(cond, ok_text, fail_text):
        nonlocal failures
        print(f"{'ok  ' if cond else 'FAIL'} fair ({lab.mode}): {ok_text if cond else fail_text}")
        failures += not cond

    # Bun в QEMU без KVM стартует долго.
    up = False
    for _ in range(300):
        c = lab.conn(lab.client(250), dport=APP_PORT)
        if c.connect(1.0):
            r = c.request("/", 5.0)
            c.close()
            if r and r[0] == 200:
                up = True
                break
        lab.pump(1.0)
    if not up:
        print(f"FAIL fair ({lab.mode}): Bun не ответил через входную точку")
        return 1

    # 1. Офис за NAT: 12 одновременных запросов с одного адреса при
    # свободном сервере — без отказов (прежний жёсткий лимит был 8 на адрес).
    # Больше в QEMU без KVM не «свободный сервер»: Bun отвечает около 10 раз
    # в секунду, и запросы прождали бы в очереди дольше 2 с.
    conns = open_many(lab, [lab.client(10)] * 12)
    codes, _ = run_parallel(lab, conns, "/work?ms=50", 60)
    for c in conns:
        c.close()
    check(len(conns) == 12 and codes.count(200) == 12,
          "офис за NAT: 12 одновременных запросов с одного адреса — все 200",
          f"офис за NAT: открыто {len(conns)} из 12, ответы {sorted(codes, key=str)}")
    lab.pump(1.0)

    # 2. Один против многих: адрес-нарушитель открывает 40 тяжёлых запросов,
    # затем 10 честных адресов — по одному. Честные проходят (их доля и
    # очередь в обход нарушителя), отказы — у нарушителя: 429 за долю
    # (RESILIENCE Т4) или 503 за очередь.
    hog = open_many(lab, [lab.client(20)] * 40)
    hog_starts = [c.begin(f"/work?ms=1500&i={i}") for i, c in enumerate(hog)]
    lab.pump(0.5)
    honest = open_many(lab, [lab.client(30 + i) for i in range(10)])
    codes, times = run_parallel(lab, honest, "/work?ms=50", 60)
    lab.pump_until(lambda: all(c.reset or c.complete(s) for c, s in zip(hog, hog_starts)), 60)
    hog_codes = [(c.result(s) or (None,))[0] for c, s in zip(hog, hog_starts)]
    for c in hog + honest:
        c.close()
    slowest = max((t for t in times if t is not None), default=0)
    refused = hog_codes.count(429) + hog_codes.count(503)
    check(codes.count(200) == len(honest) == 10 and refused > 0,
          f"один против многих: честные 10 из 10 (последний за {slowest:.1f} с), "
          f"у нарушителя 200 × {hog_codes.count(200)}, 429 × {hog_codes.count(429)}, 503 × {hog_codes.count(503)}",
          f"один против многих: честные {sorted(codes, key=str)} из {len(honest)}, "
          f"нарушитель {sorted(hog_codes, key=str)}")

    # 2а. Удержание мест: один, затем два адреса открывают все соединения,
    # какие им дают, и держат их — молча или после ответа (keep-alive). Другой
    # адрес получает ответы без отказов, хотя двое вместе занимают весь пул.
    for holders, quiet in [(1, True), (1, False), (2, True), (2, False)]:
        lab.pump(1.0)
        held = []
        for k in range(holders):
            # Пачками: полуоткрытых пул держит не больше половины.
            for _ in range(4):
                held += open_many(lab, [lab.client(60 + k)] * 15, 5.0)
        if not quiet:
            # По одному: 48 запросов разом — уже не удержание, а нагрузка.
            for i, c in enumerate(held):
                c.request(f"/?hold={i}", 5.0)
        times = []
        codes = []
        for i in range(10):
            t0 = time.monotonic()
            c = lab.conn(lab.client(70), dport=APP_PORT)
            r = c.request(f"/?other={i}", 10.0) if c.connect(5.0) else None
            codes.append(r and r[0])
            times.append(time.monotonic() - t0)
            c.close()
        alive = sum(not (c.reset or c.fin) for c in held)
        what = f"{holders} адр. держат {len(held)} соединений {'молча' if quiet else 'после ответа'}"
        check(codes == [200] * 10 and len(held) >= 40 * holders,
              f"{what}: другому адресу 10 ответов из 10, дольше всех {max(times):.1f} с (осталось {alive})",
              f"{what}: другому адресу {codes}, {max(times):.1f} с (осталось {alive})")
        for c in held:
            c.close()

    # 2б. Поддельные SYN с двадцати адресов, когда из 96 мест свободно меньше
    # четверти: доля считается по настоящим клиентам, и клиент с десятью
    # соединениями, как у всех, открывает одиннадцатое. Поддельных меньше
    # четверти пула: дальше порт перешёл бы на SYN cookies.
    lab.pump(1.0)
    crowd = [open_many(lab, [lab.client(80 + k)] * 10, 5.0) for k in range(7)]
    lab.pump(0.5)
    codes = []
    for k in range(2):
        for i in range(20):
            Conn(lab, lab.client(100 + 20 * k + i), random.randrange(1024, 65535), 65535, dport=APP_PORT).syn()
        lab.pump(0.2)
        c = lab.conn(lab.client(80 + k), dport=APP_PORT)
        r = c.request(f"/?eleventh={k}", 10.0) if c.connect(3.0) else None
        codes.append(r and r[0])
        c.close()
        lab.pump(4.0)  # полуоткрытые истекают (SYN_TIMEOUT_MS)
    check(codes == [200, 200] and [len(c) for c in crowd] == [10] * 7,
          "поддельные SYN с чужих адресов долю клиента не уменьшают",
          f"поддельные SYN с чужих адресов: ответы {codes}, соединений {[len(c) for c in crowd]}")
    for c in sum(crowd, []):
        c.close()

    # 3. HTTP/2 (этап 13): нарушитель — одно соединение TLS с 40 тяжёлыми
    # потоками. Терминатор шлёт каждый поток во входную точку с адресом
    # клиента в PROXY, и доля считается по адресу, а не по соединению: 10
    # честных адресов проходят, отказы (429 или 503) — у потоков нарушителя.
    if os.environ.get("FAIR_H2") == "1":
        lab.pump(2.0)
        h2 = TlsH2(lab, lab.client(21))
        if not h2.connect():
            check(False, "", "HTTP/2: соединение TLS с ALPN h2 не установлено")
            return failures
        sids = [1 + 2 * i for i in range(40)]
        for i, sid in enumerate(sids):
            h2.get(sid, f"/work?ms=1500&i=h2-{i}")
        lab.pump(0.5)
        honest = open_many(lab, [lab.client(40 + i) for i in range(10)])
        codes, times = run_parallel(lab, honest, "/work?ms=50", 60)
        lab.pump_until(lambda: (h2.poll(), set(sids) <= h2.ended)[1], 120)
        h2.poll()
        hog_codes = [h2.status.get(sid) for sid in sids]
        for c in honest:
            c.close()
        h2.tcp.close()
        slowest = max((t for t in times if t is not None), default=0)
        refused = hog_codes.count(429) + hog_codes.count(503)
        check(codes.count(200) == len(honest) == 10 and refused > 0,
              f"HTTP/2 против многих: честные 10 из 10 (последний за {slowest:.1f} с), "
              f"у 40 потоков одного соединения 200 × {hog_codes.count(200)}, 429 × {hog_codes.count(429)}, 503 × {hog_codes.count(503)}",
              f"HTTP/2 против многих: честные {sorted(codes, key=str)} из {len(honest)}, "
              f"потоки нарушителя {sorted(hog_codes, key=str)}")
    return failures


WS_UPGRADE = ("Upgrade: websocket\r\nConnection: Upgrade\r\n"
              "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n")


def sharedport(lab):
    """Два сайта на одном порту входной точки (manifests/shared-port.toml):
    посетители медленного сайта — с многих адресов, доля адреса их не
    сдерживает — не отнимают мест у соседнего."""
    failures = 0

    def check(cond, ok_text, fail_text):
        nonlocal failures
        print(f"{'ok  ' if cond else 'FAIL'} shared-port: {ok_text if cond else fail_text}", flush=True)
        failures += not cond

    def ask(client, host, path, timeout=10.0, extra="", keep=False):
        """(код или None, секунды, соединение) одного запроса в новом соединении."""
        t0 = time.monotonic()
        c = lab.conn(lab.client(client), dport=80)
        code = None
        if c.connect(timeout):
            c.opened = time.monotonic() - t0
            start = c.begin(path, host, extra)
            lab.pump_until(lambda: c.reset or b"\r\n\r\n" in c.data[start:], timeout)
            head = bytes(c.data[start:]).split(b" ", 2)
            code = int(head[1]) if len(head) > 2 else None
        if not keep:
            c.close()
        return code, time.monotonic() - t0, c

    for host in ("slow.test", "near.test"):
        for _ in range(300):
            if ask(250, host, "/", 5.0)[0] == 200:
                break
            lab.pump(1.0)
        else:
            print(f"FAIL shared-port: {host} не отвечает")
            return 1

    def near(count, between=lambda: None):
        out = []
        for i in range(count):
            between()
            code, took, c = ask(200 + i, "near.test", f"/?near={count}-{i}")
            out.append((code, took))
            if took > 1.0:
                print(f"     сосед, запрос {i}: {took:.1f} с, из них соединение {getattr(c, 'opened', took):.1f} с")
        return [c for c, _ in out], sorted(t for _, t in out)

    codes, times = near(10)
    check(codes == [200] * 10, f"сосед один: 10 ответов из 10, дольше всех {times[-1]:.1f} с", f"сосед один: {codes}")

    # 1. Ответа медленного сайта ждут сто посетителей, по пять с адреса;
    # получивший отказ приходит снова.
    held, asked = [], 0

    def crowd():
        nonlocal held, asked
        for c, start in held:
            if c.reset or c.fin or c.complete(start):
                c.close()
        held = [(c, start) for c, start in held if (c.src, c.port) in lab.conns]
        busy = collections.Counter(c.src for c, _ in held)
        new = [lab.conn(lab.client(20 + k), dport=80) for k in range(20) for _ in range(5 - busy[lab.client(20 + k)])]
        for c in new:
            c.syn()
        lab.pump_until(lambda: all(c.rcv_nxt is not None or c.reset for c in new), 2.0)
        for c in new:
            if c.rcv_nxt is None or c.reset:
                c.close()
                continue
            c.send_tcp(ACK)
            c.established = True
            asked += 1
            held.append((c, c.begin(f"/work?ms=25000&i={asked}", "slow.test")))

    for _ in range(3):
        crowd()
        lab.pump(0.5)
    codes, times = near(15, crowd)
    check(codes == [200] * 15 and times[-1] < 2.0,
          f"медленного сайта ждут {len(held)} посетителей: соседу 15 ответов из 15, дольше всех {times[-1]:.1f} с",
          f"медленного сайта ждут {len(held)} посетителей: соседу {codes}, медиана {times[7]:.1f} с, дольше всех {times[-1]:.1f} с")
    for c, _ in held:
        c.close()
    lab.pump(3.0)

    # 2. Туннели: у медленного сайта их столько, сколько даёт порт, по одному
    # с адреса, и все только что говорили.
    tunnels = [ask(20 + k, "slow.test", "/ws", 10.0, WS_UPGRADE, keep=True) for k in range(40)]
    opened = sum(code == 101 for code, _, _ in tunnels)
    code, took, c = ask(240, "near.test", "/ws", 10.0, WS_UPGRADE, keep=True)
    check(code == 101 and opened >= 16,
          f"у медленного сайта {opened} туннелей из 40: соседу туннель за {took:.1f} с",
          f"у медленного сайта {opened} туннелей из 40: соседу {code}")
    for _, _, x in tunnels + [(code, took, c)]:
        x.close()
    lab.pump(3.0)

    # 3. Кэш (4 МиБ): посетители медленного сайта не читают ответы в 1 МБ (больше
    # буфера отправки ядра), и те лежат недополученными; ответ соседа всё равно попадает в кэш.
    def cached(key):
        """Ответил ли сосед второй раз из кэша."""
        bodies = []
        for _ in range(2):
            c = lab.conn(lab.client(230), dport=80)
            if c.connect():
                start = c.begin(f"/cached?ttl=300&size=200000&k={key}", "near.test")
                lab.pump_until(lambda: c.reset or c.complete(start), 10)
            c.close()
            bodies.append(bytes(c.data).partition(b"\r\n\r\n")[2])
        return bodies[0] == bodies[1] and len(bodies[0]) > 200000

    check(cached("alone"), "ответ соседа из кэша", "ответ соседа не попал в кэш и без помех")
    unread = []
    for k in range(24):
        c = lab.conn(lab.client(40 + k), window=2048, dport=80)
        c.connect()
        unread.append(c)
    # Все сразу: нечитающего входная точка закрывает через 10 с.
    for k, c in enumerate(unread):
        c.hold_acks = True
        c.begin(f"/cached?ttl=300&size=1000000&k=big{k}", "slow.test")
    lab.pump(1.0)
    hits = sum(cached(f"crowded{i}") for i in range(5))
    check(hits == 5, "медленный сайт занял кэш недополученными ответами: у соседа 5 из 5 из кэша",
          f"медленный сайт занял кэш недополученными ответами: у соседа {hits} из 5 из кэша")
    for c in unread:
        c.close()
    return failures


def sharedtls(lab):
    """То же, что sharedport, но через терминатор TLS (64 места): посетителей
    медленного сайта больше, чем мест, все с разных адресов, и потерявший
    место приходит снова."""
    check, failures = checker("shared-port https")

    def near(count, between=lambda: None):
        """Коды и время ответов соседа. До его клиентов 100 мс пути: на каждый
        шаг они отвечают с этой задержкой."""
        out = []
        for i in range(count):
            t0 = time.monotonic()
            c = TlsH1(lab, lab.client(201 + i), sni="near.test")
            c.tcp.syn()
            ready = asked = False
            while time.monotonic() - t0 < 10 and not c.gone() and b"\r\n\r\n" not in c.buf:
                until = time.monotonic() + 0.1
                while time.monotonic() < until:
                    between()
                    lab.pump(0.02)
                if not ready:
                    ready = c.step()
                elif not asked:
                    c.begin(f"/?near={count}-{i}")
                    asked = True
                else:
                    c.read()
            code = int(c.buf.split()[1]) if b"\r\n\r\n" in c.buf else None
            out.append((code or ("запрос" if asked else "рукопожатие"), time.monotonic() - t0))
            c.tcp.close()
        return [c for c, _ in out], sorted(t for _, t in out)

    for host in ("slow.test", "near.test"):
        for _ in range(300):
            c = TlsH1(lab, lab.client(250), sni=host)
            code = c.get("/", 5.0) if c.connect(5.0) else None
            c.tcp.close()
            if code == 200:
                break
            lab.pump(1.0)
        else:
            print(f"FAIL shared-port https: {host} не отвечает")
            return 1
    codes, times = near(10)
    check(codes == [200] * 10, f"сосед один: 10 ответов из 10, дольше всех {times[-1]:.1f} с", f"сосед один: {codes}")

    fresh, held, lost, asked = {}, {}, 0, 0

    def crowd():
        """Посетители 1–100: шаг рукопожатий, запросы и возвращение ушедших."""
        nonlocal lost, asked
        for n in [n for n, c in held.items() if c.gone() or b"\r\n\r\n" in c.read()]:
            held.pop(n).tcp.close()
            lost += 1
        for n in [n for n, c in fresh.items() if c.gone()]:
            fresh.pop(n).tcp.close()
        for n in [n for n, c in fresh.items() if c.step()]:
            asked += 1
            held[n] = fresh.pop(n)
            held[n].begin(f"/work?ms=25000&i={asked}")
        for n in [n for n in range(1, 101) if n not in held and n not in fresh][:max(0, 4 - len(fresh))]:
            fresh[n] = TlsH1(lab, lab.client(n), sni="slow.test")
            fresh[n].tcp.syn()

    end = time.monotonic() + 25
    while time.monotonic() < end:
        crowd()
        lab.pump(0.05)
    before = lost
    waiting = len(held)

    # Запросы соседа по 6 с: место за ними остаётся до ответа.
    long = [TlsH1(lab, lab.client(221 + i), sni="near.test") for i in range(6)]
    begun = [c.connect(10.0) for c in long]
    for i, c in enumerate(long):
        if begun[i]:
            c.begin(f"/work?ms=6000&n={i}")
    codes, times = near(15, crowd)
    until = time.monotonic() + 10
    while time.monotonic() < until and not all(b"\r\n\r\n" in c.read() or c.gone() for c in long):
        crowd()
        lab.pump(0.02)
    done = sum(b" 200 " in bytes(c.read()[:20]) for c in long)
    check(done == len(long), "запросы соседа по 6 с: ответили все", f"запросы соседа по 6 с: ответили {done} из {len(long)}, соединений {sum(begun)}")
    print(f"     ждут ответа {waiting}, потеряли место до соседа {before}, при нём {lost - before}")
    check(waiting >= 40, f"медленного сайта ждут {waiting}", f"медленного сайта ждут только {waiting}")
    check(codes == [200] * 15 and times[-1] < 3.0,
          f"соседу 15 ответов из 15, дольше всех {times[-1]:.1f} с",
          f"соседу {codes}, медиана {times[7]:.1f} с, дольше всех {times[-1]:.1f} с")
    return len(failures)


def sharedh2(lab):
    """То же для потоков HTTP/2: у терминатора мало кучи ядра, посетители
    медленного сайта — с сорока адресов, по десять запросов в соединении, и
    вместо законченного запроса начинают новый. Соседу нужна страница — восемь
    запросов разом."""
    check, failures = checker("shared-port h2")
    page = [1 + 2 * k for k in range(8)]

    def visit(client, path, during, timeout=10.0):
        """Коды восьми запросов страницы соседа и время до последнего."""
        t0 = time.monotonic()
        c = TlsH2(lab, lab.client(client), sni="near.test")
        if c.connect(timeout):
            for sid in page:
                c.get(sid, f"{path}n={client}-{sid}")
            while time.monotonic() - t0 < timeout and not c.ended.issuperset(page) and not (c.tcp.reset or c.tcp.fin):
                during()
                lab.pump(0.02)
                c.poll()
        c.tcp.close()
        return [c.status.get(sid) for sid in page], time.monotonic() - t0

    for host in ("slow.test", "near.test"):
        for _ in range(300):
            c = TlsH1(lab, lab.client(250), sni=host)
            code = c.get("/", 5.0) if c.connect(5.0) else None
            c.tcp.close()
            if code == 200:
                break
            lab.pump(1.0)
        else:
            print(f"FAIL shared-port h2: {host} не отвечает")
            return 1
    codes, took = visit(200, "/?", lambda: None)
    check(codes == [200] * 8, f"сосед один: страница из 8 запросов за {took:.1f} с", f"сосед один: {codes}")

    crowd, seen = {}, collections.Counter()

    def attack():
        """У каждого посетителя десять начатых запросов; ушедший возвращается."""
        for n, (c, active) in list(crowd.items()):
            if c.tcp.reset or c.tcp.fin:
                seen["закрыто"] += 1
                c.tcp.close()
                del crowd[n]
                continue
            c.poll()
            for sid in active & c.ended:
                seen[c.status.get(sid)] += 1
            active -= c.ended
            # Не чаще одного нового запроса за обход: отказы не превращаются в поток.
            if len(active) < 10:
                sid = c.next_sid
                c.next_sid += 2
                c.get(sid, f"/work?ms=25000&i={n}-{sid}")
                active.add(sid)

    def join(n):
        c = TlsH2(lab, lab.client(n), sni="slow.test")
        if c.connect(5.0):
            c.next_sid = 1
            crowd[n] = (c, set())

    for n in range(1, 41):
        join(n)
        attack()
    until = time.monotonic() + 6
    while time.monotonic() < until:
        attack()
        lab.pump(0.05)
    print(f"     соединений {len(crowd)}, начатых запросов {sum(len(a) for _, a in crowd.values())}, исходы: {dict(seen)}")

    # Запросы соседа по 6 с идут, пока приходят и уходят другие.
    long = TlsH2(lab, lab.client(240), sni="near.test")
    if long.connect(10.0):
        for sid in page:
            long.get(sid, f"/work?ms=6000&n={sid}")
    visits = []
    for i in range(10):
        visits.append(visit(201 + i, "/?", attack))
        for n in [n for n in range(1, 41) if n not in crowd][:1]:
            join(n)
        long.poll()
    until = time.monotonic() + 10
    while time.monotonic() < until and not long.ended.issuperset(page) and not (long.tcp.reset or long.tcp.fin):
        attack()
        lab.pump(0.02)
        long.poll()
    done = sum(long.status.get(sid) == 200 for sid in page)
    check(done == 8, "запросы соседа по 6 с: ответили все", f"запросы соседа по 6 с: ответили {done} из 8: {dict(long.status)}")
    good = sum(codes == [200] * 8 for codes, _ in visits)
    slowest = max(took for _, took in visits)
    print(f"     исходы медленного сайта: {dict(seen)}")
    check(good == 10 and slowest < 5.0, f"соседу 10 страниц из 10, дольше всех {slowest:.1f} с",
          f"соседу {good} страниц из 10, дольше всех {slowest:.1f} с; исходы: "
          f"{dict(collections.Counter(code for codes, _ in visits for code in codes))}")
    return len(failures)


def loss(lab):
    """Потери в канале: клиент без SACK (как старые стеки) отбрасывает
    сегменты не по порядку и шлёт повторные ACK. Четыре скачивания BIG.BIN
    одновременно с четырёх адресов при выброшенном каждом N-м сегменте: тела
    совпадают с скачанным без потерь, ядро чинит потери быстрыми повторами
    (в том числе по частичному ACK, NewReno), а не только таймаутом."""
    failures = 0

    def check(cond, ok_text, fail_text):
        nonlocal failures
        print(f"{'ok  ' if cond else 'FAIL'} loss ({lab.mode}): {ok_text if cond else fail_text}")
        failures += not cond

    healthy = False
    for _ in range(150):
        c = lab.conn(lab.client(250))
        if c.connect(1.0):
            r = c.request("/healthz")
            c.close()
            if r and r[0] == 200:
                healthy = True
                break
        lab.pump(1.0)
    if not healthy:
        print(f"FAIL loss ({lab.mode}): гость не ответил на /healthz")
        return 1

    c = lab.conn(lab.client(200))
    t = time.monotonic()
    ref = c.request("/BIG.BIN", 120.0) if c.connect() else None
    clean_s = time.monotonic() - t
    c.close()
    if not ref or ref[0] != 200 or len(ref[2]) < 1 << 20:
        print(f"FAIL loss ({lab.mode}): BIG.BIN без потерь: {ref[0] if ref else 'нет ответа'}")
        return 1
    base = metrics(lab)

    every = lab.drop_every = int(os.environ.get("LOSS_EVERY", "29"))
    conns = [lab.conn(lab.client(210 + i)) for i in range(4)]
    conns = [c for c in conns if c.connect()]
    t0 = time.monotonic()
    starts = [c.begin("/BIG.BIN") for c in conns]
    lab.pump_until(lambda: all(c.reset or c.complete(s) for c, s in zip(conns, starts)), 300)
    lossy_s = time.monotonic() - t0
    # Тело — всё принятое после заголовков, даже если затем пришёл RST:
    # скачавший первым ждёт остальных, сервер закрывает простаивающее
    # соединение, а стенд не шлёт FIN — через CLOSE_LINGER_MS приходит сброс.
    bodies = [bytes(c.data[s:]).partition(b"\r\n\r\n")[2] for c, s in zip(conns, starts)]
    for c in conns:
        c.close()
    lab.drop_every = 0
    after = metrics(lab)
    delta = {k: after.get(k, 0) - base.get(k, 0)
             for k in ("tcp_rto_retransmits", "tcp_fast_retransmits", "tcp_partial_ack_retransmits",
                       "tcp_loss_probes")}

    if not all(b == ref[2] for b in bodies):
        for c in conns:
            print(f"     {c.src}: сброс {c.reset}, принято {len(c.data)}, вне порядка {len(c.ooo)}")
            if c.reset:
                c.print_trace(t0)
    check(len(conns) == 4 and all(b == ref[2] for b in bodies),
          f"4 × BIG.BIN ({len(ref[2]) >> 20} МиБ) при потере каждого {every}-го сегмента — "
          f"тела совпадают с скачанным без потерь (выброшено {lab.dropped})",
          f"открыто {len(conns)} из 4, длины тел {[len(b) for b in bodies]} из {len(ref[2])}")
    check(delta["tcp_fast_retransmits"] > 0 and delta["tcp_partial_ack_retransmits"] > 0,
          f"повторы: быстрые {delta['tcp_fast_retransmits']}, по частичному ACK "
          f"{delta['tcp_partial_ack_retransmits']}, пробы хвоста {delta['tcp_loss_probes']}, "
          f"по таймауту {delta['tcp_rto_retransmits']}",
          f"нет быстрых повторов или повторов по частичному ACK: {delta}")
    # Без NewReno каждая вторая потеря в окне ждала таймаута (200 мс): на
    # тысяче потерь это минуты. Предел — с запасом на QEMU без KVM (2026-12-11:
    # 15 с; одно скачивание без потерь сразу после загрузки — около 60 с).
    limit = 90.0
    check(lossy_s < limit,
          f"скачивания с потерями — {lossy_s:.1f} с (без потерь одно — {clean_s:.1f} с)",
          f"скачивания с потерями — {lossy_s:.1f} с, предел {limit:.0f} с: {delta}")

    # Клиент с узким каналом и `Connection: close`: весь ответ уже в буфере
    # отправки, сервер закрыл соединение, а клиент забирает 12 КиБ/с. Общий
    # срок закрытия (10 с) обрывал такой ответ.
    size = 200_000
    c = lab.conn(lab.client(220), window=6144)
    t0 = time.monotonic()
    if c.connect():
        c.hold_acks = True
        c.send(f"GET /test/stream/{size} HTTP/1.1\r\nHost: wsos\r\nConnection: close\r\n\r\n".encode())
        while not (c.reset or c.fin) and time.monotonic() - t0 < 90:
            lab.pump(0.5)
            c.send_tcp(ACK)
    if c.reset:
        c.print_trace(t0)
    got = len(bytes(c.data).partition(b"\r\n\r\n")[2])
    slow_s = time.monotonic() - t0
    c.close()
    check(got == size and c.fin and slow_s > 12,
          f"медленный клиент при Connection: close — ответ целиком за {slow_s:.0f} с",
          f"медленный клиент при Connection: close — {got} из {size} байт за {slow_s:.0f} с, "
          f"сброс {c.reset}, FIN {c.fin}")
    return failures


def get(lab, src, dst, path="/healthz", dport=None, timeout=5.0):
    """GET на адрес гостя `dst`: (код, заголовки, тело) или None."""
    c = lab.conn(src, dport=dport, dst=dst)
    r = c.request(path, timeout) if c.connect(timeout) else None
    c.close()
    return r


def wait_guest(lab, src, dst, dport=None, path="/healthz", attempts=300):
    """Ждёт ответа 200 от загружающегося гостя."""
    for _ in range(attempts):
        r = get(lab, src, dst, path, dport, 1.0)
        if r and r[0] == 200:
            return True
        lab.pump(1.0)
    return False


def slaac_address(prefix, mac):
    """Адрес из сети /64 и MAC (EUI-64)."""
    eui = bytes([mac[0] ^ 2]) + mac[1:3] + b"\xff\xfe" + mac[3:]
    return socket.inet_ntop(socket.AF_INET6, addr(prefix)[:8] + eui)


def checker(name):
    """Печать результата проверки и счёт неудач."""
    failures = []

    def check(cond, ok_text, fail_text):
        print(f"ok   {name}: {ok_text}" if cond else f"FAIL {name}: {fail_text}")
        if not cond:
            failures.append(fail_text)

    return check, failures


def ipv6(lab):
    """Ядро с manifests/ipv6.toml: основной и дополнительный IPv4, SLAAC и
    дополнительный IPv6. Клиентам IPv6 порт 8080 открыт только из
    2001:db8:2::/48 (http_allow)."""
    check, failures = checker("ipv6")
    static, extra4 = "2001:db8:5::7", "10.0.2.16"
    lab.guest6.add(static)
    good, closed = "2001:db8:2::100", "2001:db8:66::100"
    if not wait_guest(lab, lab.client(250), lab.guest_ip):
        print("FAIL ipv6: гость не ответил на /healthz")
        return True
    slaac, local = (slaac_address(p, lab.guest_mac) for p in (PREFIX6, "fe80::"))
    lab.guest6.update((slaac, local))
    check(lab.solicits > 0, "гость спросил маршрутизатор (RS)", "гость не спросил маршрутизатор")

    lab.adverts.clear()
    for target in (slaac, static, local):
        lab.solicit(target)
    lab.pump(1.0)
    check({a for a, mac in lab.adverts if mac == lab.guest_mac} == {slaac, static, local},
          f"NDP: отвечает за {slaac}, {static} и {local}", f"NDP: ответы {lab.adverts}")
    lab.adverts.clear()
    lab.solicit(slaac, hops=64)
    lab.pump(1.0)
    check(not lab.adverts, "NDP: запрос не с этого канала (hop limit 64) отброшен", f"NDP: ответ {lab.adverts}")

    # Первый ping узнаёт MAC клиента: до ответа NDP ответы теряются.
    for dst, src in ((slaac, good), (static, "2001:db8:2:1::100"), (local, "fe80::99"), (extra4, lab.client(171))):
        lab.ping(src, 1, dst)
        lab.pump(1.2)
        n = lab.ping(src, 3, dst)
        check(n == 3, f"ping {dst}: 3 ответа из 3", f"ping {dst}: {n} ответов из 3")
    # Без адреса источника (::) — без ответа: ответ «в никуда» уронил бы ядро.
    group = socket.inet_ntop(socket.AF_INET6, addr("ff02::1:ff00:0")[:13] + addr(slaac)[13:])
    lab.adverts.clear()
    lab.send_icmp6("::", group, struct.pack("!BBHI", 135, 0, 0, 0) + addr(slaac))
    lab.pump(0.5)
    check(not lab.adverts, "NDP: вопрос с :: отброшен", f"NDP: вопрос с ::, ответ {lab.adverts}")
    nowhere = lab.ping("::", 3, slaac)
    lab.pump(1.2)
    n = lab.ping(good, 1, slaac)
    check(nowhere == 0 and n == 1, "ping с ::: без ответа, ядро живо", f"ping с ::: {nowhere} ответов, затем {n} из 1")
    lab.ping("2001:db8:2:3::1", 1, slaac)
    lab.pump(1.2)
    # Частота — на сеть /64: сорок адресов одной сети делят одно ведро.
    before = len(lab.icmp_replies)
    for i in range(40):
        lab.send_icmp6(f"2001:db8:2:3::{i + 1:x}", slaac, struct.pack("!BBHHH", 128, 0, 0, 7, i) + b"x" * 8, 64)
    lab.pump(1.5)
    n = len(lab.icmp_replies) - before
    check(n <= 8, f"ping: 40 адресов одной /64 получили {n} ответов", f"ping: 40 адресов одной /64 получили {n} ответов")

    for dst, src, what in ((lab.guest_ip, lab.client(249), "основной IPv4"), (extra4, lab.client(249), "дополнительный IPv4"),
                           (slaac, good, "адрес SLAAC"), (static, good, "статический IPv6")):
        r = get(lab, src, dst)
        check(r and r[0] == 200 and r[2] == b"ok\n", f"HTTP: {what} {dst} отвечает", f"HTTP: {what} {dst}: {r}")
    r = get(lab, good, slaac, "/")
    check(r and r[0] == 200 and b"<html" in r[2].lower(), "HTTP: страница сайта по IPv6", f"HTTP: GET / по IPv6: {r and r[0]}")

    c = lab.conn(good, dport=81, dst=slaac)
    c.connect(2.0)
    check(c.reset, "порт без службы: отказ (RST), как по IPv4", "порт 81 по IPv6: нет RST")
    c.close()

    # Что фильтр отбрасывает молча: ни SYN-ACK, ни RST.
    def silent(what, send, counter="rx_filtered"):
        base = metrics(lab)
        c = lab.conn(closed, dst=slaac)
        send(c)
        lab.pump(1.0)
        answered = c.rcv_nxt is not None or c.reset
        lab.conns.pop((c.src, c.port), None)
        grew = metrics(lab).get(counter, 0) - base.get(counter, 0)
        check(not answered and grew > 0, f"фильтр: {what} — без ответа ({counter} +{grew})",
              f"фильтр: {what}: ответ {answered}, {counter} +{grew}")

    def as_client(c, src=None, dst=None):
        lab.conns.pop((c.src, c.port), None)
        c.src, c.dst = src or good, dst or slaac
        lab.conns[(c.src, c.port)] = c

    def raw(proto, header):
        """SYN разрешённого клиента за заголовком расширения."""
        def send(c):
            as_client(c)
            whole, sent = lab.send_ip, []
            lab.send_ip = lambda src, _, payload, dst=None: sent.append(payload)
            try:
                c.syn()
            finally:
                lab.send_ip = whole
            lab.send_ip(c.src, proto, header + sent[0], c.dst)
        return send

    silent("порт 8080 закрыт для 2001:db8:66::/48", lambda c: c.syn())
    silent("SYN за Destination Options", raw(60, bytes([6, 0, 1, 4, 0, 0, 0, 0])))
    silent("SYN за Hop-by-Hop", raw(0, bytes([6, 0, 1, 4, 0, 0, 0, 0])))
    silent("SYN во фрагменте", raw(44, bytes([6, 0, 0, 0, 0, 0, 0, 1])))
    other = slaac_address("2001:db8:99::", lab.guest_mac)
    silent(f"чужой адрес {other} с тем же окончанием", lambda c: (as_client(c, dst=other), c.syn()))
    for src, what in ((slaac, "свой адрес в источнике"), ("::ffff:10.0.2.15", "IPv4 в записи IPv6"), ("::1", "петля в источнике")):
        silent(what, lambda c, src=src: (as_client(c, src), c.syn()), "rx_martian")

    # Соединений — 4 на сеть /64, а не на адрес.
    held = [lab.conn(f"2001:db8:2:7::{i + 1:x}", dst=slaac) for i in range(4)]
    opened = sum(c.connect() for c in held)
    fifth = lab.conn("2001:db8:2:7:1:2:3:4", dst=slaac)
    fifth_ok = fifth.connect()
    r = get(lab, "2001:db8:2:8::1", slaac)
    check(opened == 4 and not fifth_ok and r and r[0] == 200,
          "лимит соединений — на /64: пятый адрес сети сброшен, соседняя сеть обслужена",
          f"лимит соединений: открыто {opened}, пятое {fifth_ok}, соседняя сеть {r}")
    for c in (*held, fifth):
        c.close()
    codes = []
    addresses, started = 0, time.monotonic()
    # Запас пополняется, пока идёт серия: на медленной машине она длиннее.
    while codes.count(429) < 5 and addresses < 20:
        addresses += 1
        c = lab.conn(f"2001:db8:2:9::{addresses:x}", dst=slaac)
        if c.connect():
            for _ in range(20):
                r = c.request("/healthz")
                codes.append(r and r[0])
        c.close()
    took = time.monotonic() - started
    # По 20 запросов с адреса: будь лимит на адрес (всплеск 40), отказов не
    # было бы вовсе. Сверх всплеска проходит не больше пополнения, 20 в секунду.
    check(40 <= codes.count(200) <= 41 + 20 * took and codes.count(429) >= 5,
          f"лимит запросов — на /64: за {took:.1f} с с {addresses} адресов {codes.count(200)} × 200, {codes.count(429)} × 429",
          f"лимит запросов: за {took:.1f} с с {addresses} адресов коды {collections.Counter(codes)}")
    return bool(failures)


def dhcp6(lab):
    """Ядро с manifests/ipv6-dhcp.toml: адрес, DNS, продление, конец аренды,
    другой адрес, порченые ответы, отказ от адреса при выключении."""
    check, failures = checker("dhcp6")
    first, second, bad = "2001:db8:1::a1", "2001:db8:1::b2", "2001:db8:1::bad"
    client = "2001:db8:2::100"
    lab.guest6.update((first, second, bad))

    def spoil(guest, reply):
        # Перед верным ответом — чужой адрес: с другой сети, в другом обмене,
        # оборванным; и групповой адрес вместо своего.
        forged = reply.replace(addr(lab.dhcp6["address"]), addr(bad))
        return [("2001:db8:66::1", forged), (ROUTER6, forged[:1] + b"\0\0\0" + forged[4:]), (ROUTER6, forged[:-3]),
                (ROUTER6, forged[:4]), (ROUTER6, reply.replace(addr(lab.dhcp6["address"]), addr("ff02::5")))]
    lab.dhcp6 = {"address": first, "times": (4, 8, 12, 14), "mute": False, "spoil": spoil}
    if not wait_guest(lab, lab.client(250), lab.guest_ip):
        print("FAIL dhcp6: гость не ответил на /healthz")
        return True

    def answers(target):
        """Отвечает ли гость за адрес `target` на канале."""
        lab.adverts.clear()
        lab.solicit(target)
        lab.pump_until(lambda: any(a == target for a, _ in lab.adverts), 2.0)
        return any(a == target for a, _ in lab.adverts)

    def seen(kind, seconds):
        """Время следующего сообщения `kind` от гостя."""
        start = len(lab.dhcp6_log)
        lab.pump_until(lambda: any(k == kind for _, k in lab.dhcp6_log[start:]), seconds)
        return next((t for t, k in lab.dhcp6_log[start:] if k == kind), None)
    lab.pump_until(lambda: any(k == 3 for _, k in lab.dhcp6_log), 20.0)
    lab.pump(1.0)
    kinds = [k for _, k in lab.dhcp6_log]
    check(kinds[:2] == [1, 3], "Solicit, затем Request", f"сообщения гостя: {kinds}")
    check(answers(first) and not answers(bad), f"адрес {first} от сервера, подделки не приняты",
          f"адрес сервера: {answers(first)}, чужой: {answers(bad)}")
    check(not answers(slaac_address(PREFIX6, lab.guest_mac)), "без адреса SLAAC: сеть не для автонастройки",
          "адрес SLAAC при флаге M")
    r = get(lab, client, first, "/healthz", None, 10.0)
    check(r and r[0] == 200, "HTTP по этому адресу через маршрутизатор", f"HTTP: {r}")

    a, b = seen(5, 10.0), seen(5, 10.0)
    check(a and b and answers(first), "Renew в T1, адрес тот же", f"Renew: {a}, {b}; адрес: {answers(first)}")
    lab.dhcp6["mute"] = True
    rebind = seen(6, 15.0)
    check(rebind and answers(first), "сервер молчит: Rebind в T2, адрес ещё есть", f"Rebind: {rebind}")
    check(seen(1, 20.0) and not answers(first), "аренда кончилась: адреса нет, снова Solicit",
          f"после конца аренды: {lab.dhcp6_log[-4:]}, адрес: {answers(first)}")
    lab.dhcp6.update(mute=False, address=second, times=(2000, 3000, 4000, 5000))
    lab.pump_until(lambda: lab.dhcp6_log[-1][1] == 3, 60.0)
    lab.pump(1.0)
    check(answers(second) and not answers(first), f"сервер вернулся с другим адресом: {second}",
          f"адреса: {answers(second)}, {answers(first)}")
    r = get(lab, client, second, "/healthz", None, 10.0)
    check(r and r[0] == 200, "HTTP по новому адресу", f"HTTP: {r}")

    subprocess.run([sys.executable, "-I", "tools/qmp.py", "127.0.0.1:" + os.environ["QMP_PORT"], "system_powerdown"],
                   check=True, stdout=subprocess.DEVNULL)
    check(seen(8, 60.0), "выключение кнопкой питания: Release", f"нет Release: {lab.dhcp6_log[-3:]}")
    return bool(failures)


def ipv6app(lab):
    """Bun (userland/js/ipv6.js) на порту 3000 за входной точкой."""
    check, failures = checker("ipv6 app")
    if not wait_guest(lab, lab.client(250), lab.guest_ip, 3000, "/whoami"):
        print("FAIL ipv6 app: программа не ответила")
        return True
    slaac = slaac_address(PREFIX6, lab.guest_mac)
    lab.guest6.add(slaac)
    client = "2001:db8:2::100"
    r = get(lab, client, slaac, "/whoami", 3000, 20.0)
    body = r[2].decode() if r else ""
    check(r and r[0] == 200 and f"xff={client}" in body, f"входная точка по IPv6: программа видит клиента ({body.strip()})",
          f"входная точка по IPv6: {r}")
    r = get(lab, client, slaac, "/self", 3000, 20.0)
    check(r and r[2].startswith(b"ok"), f"сокеты программы на ::1 и ::ffff: {r and r[2].decode().strip()}", f"/self: {r}")
    r = get(lab, lab.client(249), "10.0.2.16", "/whoami", 3000, 20.0)
    check(r and b"xff=" + lab.client(249).encode() in r[2], "входная точка на дополнительном IPv4", f"дополнительный IPv4: {r}")
    return bool(failures)


class Burst(Conn):
    """Клиент, который не ждёт: ACK и запрос — сразу на SYN-ACK; запрос
    повторяется, пока не подтверждён, SYN — пока нет SYN-ACK."""

    REQ = b"GET /healthz HTTP/1.1\r\nHost: wsos\r\n\r\n"
    acked = False

    def __init__(self, *args):
        super().__init__(*args)
        # Кадры соединения: (время, направление, флаги, длина данных).
        self.frames = []

    def send_tcp(self, flags, payload=b"", options=b""):
        self.frames.append((time.monotonic(), "->", flags, len(payload)))
        super().send_tcp(flags, payload, options)

    def segment(self, seq, ack, flags, payload):
        self.frames.append((time.monotonic(), "<-", flags, len(payload)))
        first = self.rcv_nxt is None
        super().segment(seq, ack, flags, payload)
        if self.reset:
            return
        if first and self.rcv_nxt is not None:
            self.established = True
            self.send_tcp(ACK)
            self.send_tcp(PSH | ACK, self.REQ)
        elif ack == (self.seq + len(self.REQ)) & 0xFFFFFFFF and not self.acked:
            self.acked = True
            self.seq = ack

    def retry(self):
        if self.reset or self.acked:
            return
        if self.rcv_nxt is None:
            self.seq = (self.seq - 1) & 0xFFFFFFFF
            self.syn()
        else:
            self.send_tcp(PSH | ACK, self.REQ)


def tcp_options(raw):
    """Опции TCP: вид -> данные."""
    found = {}
    while raw and raw[0]:
        if raw[0] == 1:
            raw = raw[1:]
            continue
        if len(raw) < 2 or not 2 <= raw[1] <= len(raw):
            break
        found[raw[0]] = raw[2:raw[1]]
        raw = raw[raw[1]:]
    return found


class Modern(Conn):
    """Клиент с метками времени, SACK и масштабом окна 7, как современная ОС.
    Подтверждает сам: виден размер первой пачки ответа."""

    MSS, SCALE, SACK_OK, SACK, STAMP = 2, 3, 4, 5, 8

    def __init__(self, *args):
        super().__init__(*args)
        self.hold_acks = True
        self.tsval, self.echo = 1000, 0
        self.bare = 0  # сегменты гостя без метки или с меткой старее прежней
        self.sacked = False

    def send_tcp(self, flags, payload=b"", options=None):
        if options is None:
            self.tsval += 1
            options = struct.pack("!BBBBII", 1, 1, self.STAMP, 10, self.tsval, self.echo)
            if flags & SYN:
                options = struct.pack("!BBHBBBBBB", self.MSS, 4, 1460, self.SCALE, 3, 7, self.SACK_OK, 2, 1) + options[1:]
                options += b"\0" * (-len(options) % 4)
        super().send_tcp(flags, payload, options)

    def syn(self):
        self.send_tcp(SYN)
        self.seq = (self.seq + 1) & 0xFFFFFFFF

    def segment(self, seq, ack, flags, payload):
        if not flags & RST:
            seen = tcp_options(self.options)
            stamp = seen.get(self.STAMP)
            if stamp:
                value = struct.unpack("!I", stamp[:4])[0]
                self.bare += self.rcv_nxt is not None and (value - self.echo) & 0xFFFFFFFF >= 1 << 31
                self.echo = value
            else:
                self.bare += 1
            self.sacked |= self.SACK in seen
        super().segment(seq, ack, flags, payload)


def modern_by_cookie(lab, flood):
    """Соединение по cookie с метками времени: масштаб окна и SACK действуют.
    Что не так; None — всё верно."""
    for n in range(20):
        flood(300)
        # Поле окна — 100: без масштаба это 100 байт, с ним — 12800.
        lab.next_port += 1
        c = Modern(lab, lab.client(233), lab.next_port, 100)
        lab.conns[(c.src, c.port)] = c
        c.syn()
        lab.pump_until(lambda: c.rcv_nxt is not None or c.reset, 1.0)
        # Обычный SYN-ACK сервера метки не несёт: порт вышел из режима cookie.
        if c.rcv_nxt is not None and c.STAMP in tcp_options(c.syn_options):
            break
        c.close()
    else:
        return "SYN-ACK с cookie и меткой времени не получен"
    offered = tcp_options(c.syn_options)
    if c.SCALE not in offered or c.SACK_OK not in offered:
        return f"в SYN-ACK нет масштаба окна или SACK: {sorted(offered)}"
    # Подменённые масштаб, SACK и пропавшая метка соединения не открывают.
    honest = c.echo
    for forged in (honest ^ 1, honest ^ 0x10, None):
        for _ in range(4):
            if forged is None:
                c.send_tcp(ACK, options=b"")
            else:
                c.echo = forged
                c.send_tcp(ACK)
            if lab.pump_until(lambda: c.reset, 1.0):
                break
        if not c.reset:
            return f"на ACK с подменённой меткой {forged} нет RST"
        c.reset = False
    c.echo = honest
    request = b"GET /BIG.BIN HTTP/1.1\r\nHost: wsos\r\n\r\n"
    for _ in range(16):
        c.send_tcp(PSH | ACK, request)
        if lab.pump_until(lambda: c.reset or len(c.data) > 1000, 1.0):
            break
    c.seq = (c.seq + len(request)) & 0xFFFFFFFF
    first, c.established = len(c.data), True
    if c.reset or first <= 1000:
        return f"первая пачка ответа {first} байт (RST {c.reset}): масштаб окна клиента не действует"
    # Сегмент через дыру: гость сообщает о нём блоком SACK.
    keep, c.seq = c.seq, (c.seq + 10) & 0xFFFFFFFF
    for _ in range(4):
        c.send_tcp(PSH | ACK, b"later")
        if lab.pump_until(lambda: c.sacked, 1.0):
            break
    c.seq = keep
    window = c.peer_window << offered[c.SCALE][0]
    bare, sacked = c.bare, c.sacked
    c.close()
    if not sacked:
        return "на сегмент через дыру нет блока SACK"
    if bare:
        return f"сегментов без метки или с меткой из прошлого: {bare}"
    if not 1024 <= window <= 1 << 22:
        return f"окно гостя {window} байт"
    return None


def synflood(lab):
    """SYN-флуд с подменой адресов на сервер ядра (FAILURES С5): пул забит
    полуоткрытыми, порт переходит в режим SYN cookies; честный клиент
    получает SYN-ACK с cookie, его ACK (или первый сегмент с данными, если
    свободного сокета ещё нет) занимает сокет — запрос проходит. ACK с чужим
    номером соединения не открывает: в ответ RST."""
    check, failures = checker(f"synflood ({lab.mode})")
    if not wait_guest(lab, lab.client(250), lab.guest_ip):
        print(f"FAIL synflood ({lab.mode}): гость не ответил на /healthz")
        return 1
    base = metrics(lab)

    def flood(count):
        for _ in range(count):
            src = lab.client(random.randrange(1, 200))
            c = Conn(lab, src, random.randrange(1024, 65535), 65535)
            c.syn()  # не регистрируется: SYN-ACK гостя остаются без ответа

    def honest(n):
        c = lab.conn(lab.client(240 + n))
        # SYN — сразу за пачкой флуда: гость разбирает кадры по порядку, и
        # свободных сокетов к нему не остаётся.
        flood(300)
        # Под флудом канал стенда теряет кадры: SYN повторяется, как у TCP
        # клиента, с тем же номером.
        isn = c.seq
        for _ in range(4):
            c.seq = isn
            if c.connect(1.0):
                break
        else:
            return None
        req = f"GET /healthz HTTP/1.1\r\nHost: wsos\r\n\r\n".encode()
        start = len(c.data)
        # Повтор сегмента с данными, как у TCP клиента: сокет мог ещё не
        # освободиться, и гость молча отбросил ACK.
        for _ in range(16):
            c.send_tcp(PSH | ACK, req)
            flood(200)
            if lab.pump_until(lambda: c.complete(start) and len(c.data) > start, 0.5):
                break
        c.seq = (c.seq + len(req)) & 0xFFFFFFFF
        r = c.result(start)
        c.close()
        return r

    # Сокет, который RST вернул слушать, сразу достаётся следующему SYN. Счёт
    # соединений обязан перейти к новому адресу: иначе один адрес берёт больше
    # своего предела, а лишнее записано на чужой.
    def alive(src, decoy):
        conns = []
        for i in range(80):
            if decoy:
                # Прежний клиент: его SYN-ACK принят, но не подтверждён.
                old = lab.conn(lab.client(100 + i))
                old.syn()
                lab.pump_until(lambda: old.rcv_nxt is not None, 1.0)
                old.send_tcp(RST)
                lab.conns.pop((old.src, old.port), None)
            c = lab.conn(src)
            c.syn()
            conns.append(c)
            lab.pump_until(lambda: c.rcv_nxt is not None or c.reset, 1.0)
            if c.rcv_nxt is not None and not c.reset:
                c.send_tcp(ACK)
                c.established = True
        lab.pump(1.0)
        held = [c for c in conns if c.established and not c.reset]
        for c in conns:
            c.close()
        lab.pump(1.0)
        return len(held)

    plain, sly = alive(lab.client(221), False), alive(lab.client(222), True)
    check(0 < plain < 80 and sly <= plain,
          f"предел соединений с адреса: {plain}, после чужих SYN и RST — {sly}",
          f"предел соединений с адреса обойдён: {plain} обычных, {sly} после чужих SYN и RST")

    flood(2000)
    lab.pump(0.5)
    results = []
    for n in range(5):
        flood(500)
        lab.pump(0.2)
        results.append(honest(n))
    # Полуоткрытые флуда истекают (SYN_TIMEOUT_MS), и /metrics снова доступен.
    lab.pump(5.0)
    after = metrics(lab)
    ok = sum(1 for r in results if r and r[0] == 200)
    sent = after.get("syn_cookies_sent", 0) - base.get("syn_cookies_sent", 0)
    good = after.get("syn_cookies_ok", 0) - base.get("syn_cookies_ok", 0)
    check(after.get("syn_cookie_mode", 0) > base.get("syn_cookie_mode", 0) and sent > 0,
          f"флуд: порт перешёл в режим cookie, отправлено {sent} SYN-ACK с cookie",
          f"режима cookie не было: syn_cookie_mode {after.get('syn_cookie_mode')}, sent {sent}")
    # Сколько из них по cookie, зависит от скорости машины: на медленной
    # полуоткрытое флуда успевает истечь, и клиент попадает на его место без
    # cookie. Что cookie принимаются, проверяется по всему прогону ниже.
    check(ok == 5,
          f"честные клиенты во время флуда: 5 из 5 запросов прошли, принято по cookie {good}",
          f"честные клиенты: прошло {ok} из 5 ({[r and r[0] for r in results]}), принято по cookie {good}")

    # Поддельные SYN с адреса самого клиента: его узел на чужие SYN-ACK не
    # отвечает, и полуоткрытые до 21 декабря 2026 занимали лимит на адрес —
    # порт для клиента был закрыт (аудит, С-2).
    victim, passed = lab.client(205), 0
    for _ in range(5):
        for _ in range(8):
            Conn(lab, victim, random.randrange(1024, 65535), 65535).syn()
        c = lab.conn(victim)
        isn = c.seq
        for _ in range(3):
            c.seq = isn
            if c.connect(1.0):
                break
        r = c.request("/healthz") if not c.reset and c.rcv_nxt is not None else None
        passed += bool(r and r[0] == 200)
        c.close()
    check(passed == 5,
          "поддельные SYN с адреса клиента: 5 из 5 его запросов прошли",
          f"поддельные SYN с адреса клиента: прошло {passed} из 5")

    # Пачка соединений с одного адреса, часть — по cookie. Лимит на адрес тут
    # проверяется уже после рукопожатия, и отказ обязан дойти до клиента:
    # иначе тот, чьи данные подтверждены, ждёт ответа вечно. Пачек много: RST
    # терялся, когда сброс попадал на полный обход пула, у одного соединения
    # из тысячи (23 декабря 2026).
    stuck = served = refused = 0
    ports = random.sample(range(1024, 65535), 24 * 12)
    for n in range(24):
        # Порты не повторяются: ответы второго соединения с того же порта
        # уходили бы мимо первого, и оно выглядело бы зависшим.
        burst = [Burst(lab, lab.client(210 + n % 8), ports.pop(), 65535) for _ in range(12)]
        flood(300)
        for c in burst:
            lab.conns[(c.src, c.port)] = c
            c.syn()
        for _ in range(20):
            if lab.pump_until(lambda: all(c.reset or c.complete(0) and c.data for c in burst), 0.3):
                break
            for c in burst:
                c.retry()
        served += sum(1 for c in burst if c.data and c.complete(0))
        refused += sum(1 for c in burst if c.reset)
        lost = [c for c in burst if not c.reset and not c.data]
        stuck += len(lost)
        for c in lost:
            print(f"  завис {c.src}:{c.port}: SYN-ACK {c.rcv_nxt is not None}, данные подтверждены {c.acked}")
            t0 = c.frames[0][0]
            print("    " + " ".join(f"{t - t0:.2f}{way}{flags:#x}/{size}" for t, way, flags, size in c.frames))
        for c in burst:
            c.close()
    check(stuck == 0 and served > 0,
          f"288 соединений пачками по 12 с адреса: ответ {served}, отказ {refused}, зависших нет",
          f"зависло {stuck} из 288 (ответ {served}, отказ {refused})")

    flood(2000)
    wrong = modern_by_cookie(lab, flood)
    check(wrong is None,
          "соединение по cookie с метками времени: масштаб окна и SACK действуют, подменённая метка — RST",
          f"соединение по cookie с метками времени: {wrong}")

    # Клиент забыл соединение (сон, перезапуск, NAT) и открывает новое с того же
    # порта: на SYN сервер отвечает ACK прежнего соединения, клиент — RST, и
    # повторный SYN проходит. Молчание держало бы его до закрытия старого.
    lab.pump(5.0)
    again = 0
    for _ in range(3):
        old = lab.conn(lab.client(231))
        if not old.connect(3.0):
            continue
        new = Conn(lab, old.src, old.port, 65535)
        lab.conns[(new.src, new.port)] = new
        for _ in range(4):
            if new.connect(1.0) or new.reset:
                break
            new.seq = (new.seq - 1) & 0xFFFFFFFF
        r = new.request("/healthz") if new.rcv_nxt is not None and not new.reset else None
        again += bool(r and r[0] == 200)
        new.close()
    check(again == 3, "новое соединение с порта прежнего: 3 из 3 открылись",
          f"новое соединение с порта прежнего: открылось {again} из 3")

    burst_ok = metrics(lab).get("syn_cookies_ok", 0)
    by_cookie = burst_ok - base.get("syn_cookies_ok", 0)
    check(by_cookie > 0, f"за прогон принято по cookie {by_cookie}", "по cookie не принято ни одно соединение")
    # ACK с подобранным номером: соединения нет, ответ — RST.
    forged = 0
    for i in range(20):
        c = lab.conn(lab.client(230))
        c.rcv_nxt = random.randrange(1 << 32)
        c.send_tcp(ACK, b"GET / HTTP/1.1\r\n\r\n")
        lab.pump_until(lambda: c.reset, 0.5)
        forged += c.reset
        lab.conns.pop((c.src, c.port), None)
    final = metrics(lab)
    check(forged == 20 and "syn_cookies_ok" in final and final["syn_cookies_ok"] == burst_ok,
          "20 ACK с подобранным номером: все получили RST, ни одно соединение не открыто",
          f"подобранные ACK: RST {forged} из 20, принято по cookie +{final.get('syn_cookies_ok', 0) - burst_ok}")

    # Два порта в режиме cookie, дальше флуд только на 8080: второй порт (22)
    # обязан выйти из режима сам. До 28 декабря 2026 cookie считались по всем
    # портам вместе, и чужой флуд держал его в режиме без конца. Видно по
    # SYN-ACK: клиенту без меток времени cookie масштаба окна не даёт, обычный отвечает на предложенный.
    def by_cookie_on(port):
        """Отвечает ли порт номером-cookie; None — ответа нет."""
        for _ in range(4):
            c = lab.conn(lab.client(232), dport=port)
            c.send_tcp(SYN, options=struct.pack("!BBHBBBB", 2, 4, 1460, 3, 3, 7, 1))
            c.seq = (c.seq + 1) & 0xFFFFFFFF
            lab.pump_until(lambda: c.rcv_nxt is not None or c.reset, 1.0)
            lab.conns.pop((c.src, c.port), None)
            if c.rcv_nxt is not None:
                c.send_tcp(RST)
                return b"\x03\x03" not in c.syn_options
        return None

    lab.pump(5.0)
    calm = by_cookie_on(22)
    lab.pump(0.5)
    for i in range(16):
        Conn(lab, lab.client(100 + i), random.randrange(1024, 65535), 65535, 22).syn()
    lab.pump(0.5)
    entered = by_cookie_on(22)
    left = None
    started = time.monotonic()
    # Проба порта 22 сама получает cookie, а его пулу (8 сокетов) хватает
    # одного за секунду, чтобы остаться в режиме: пробы редкие.
    for _ in range(6):
        until = time.monotonic() + 4.0
        while time.monotonic() < until:
            flood(100)
            lab.pump(0.1)
        if by_cookie_on(22) is False:
            left = time.monotonic() - started
            break
    flood(100)
    flooded = by_cookie_on(GUEST_PORT)
    check(calm is False and entered is True, "порт 22: до флуда обычный SYN-ACK, под флудом — cookie",
          f"порт 22: cookie до флуда — {calm}, под флудом — {entered}")
    check(left is not None and flooded is True,
          f"порт 22 вышел из режима cookie за {left or 0:.0f} с, пока флуд держит в нём 8080",
          f"порт 22 вышел из режима: {left is not None}; 8080 в режиме: {flooded}")
    return 1 if failures else 0


def scanners(lab):
    """Замер сканеров (шаг 0): Bun (userland/js/breach.js)
    за входной точкой. Стук в закрытые порты TCP и UDP и пути чужих систем
    посчитаны по адресам, честные запросы — нет, решений никаких."""
    check, failures = checker(f"scanners ({lab.mode})")
    if not wait_guest(lab, lab.client(250), lab.guest_ip, dport=APP_PORT, path="/"):
        print(f"FAIL scanners ({lab.mode}): программа не ответила")
        return 1
    base = metrics(lab)

    def ask(client, path):
        c = lab.conn(lab.client(client), dport=APP_PORT)
        r = c.request(path, 10.0) if c.connect(5.0) else None
        c.close()
        return r and r[0]

    def delta():
        now = metrics(lab)
        return {k: now.get(f"scan_{k}", 0) - base.get(f"scan_{k}", 0) for k in ("port", "udp", "path", "host")}

    ports = range(2000, 2020)
    for port in ports:
        lab.conn(lab.client(20), dport=port).syn()
    for port in (53, 161, 1900):
        lab.send_ip(lab.client(21), 17, struct.pack("!HHHH", 40000, port, 12, 0) + b"scan")
    lab.pump(2.0)
    got = delta()
    check(got["port"] == len(ports) and got["udp"] == 3,
          "20 SYN на закрытые порты и 3 датаграммы посчитаны", f"закрытые порты: {got}")
    traps = ["/.env", "/wp-login.php", "//.git/config", "/cgi-bin/x?a=1"]
    codes = [ask(22, path) for path in traps]
    honest = [ask(23, path) for path in ("/", "/actuator/health", "/no-such-page")]
    got = delta()
    check(codes == [404] * 4 and got["path"] == 4,
          "4 пути-ловушки с ответом 404 посчитаны", f"ловушки: ответы {codes}, {got}")
    check(honest == [200, 200, 404] and got == {"port": 20, "udp": 3, "path": 4, "host": 0},
          "свой /actuator/health, обычная страница и обычный 404 — не сигнал", f"честные: ответы {honest}, {got}")
    again = [ask(n, "/") for n in (20, 21, 22)]
    after = metrics(lab)
    check(again == [200] * 3 and after.get("bans_active") == 0,
          "только замер: решений нет, адреса сканеров работают", f"ответы {again}, решений {after.get('bans_active')}")
    return 1 if failures else 0


def dhcp(lab):
    """DHCP медленнее запаса ядра (5 с) и смена адреса (FAILURES С10): ответы
    — через 9 с после первого DISCOVER, гость берёт запасной адрес, затем
    аренду (срок 20 с); при её продлении — NAK, и следующий DISCOVER получает
    новый адрес. Сервер ядра отвечает на новом адресе и молчит на старом."""
    check, failures = checker("dhcp (hetzner)")
    first, second = lab.dhcp[0], "203.0.113.20"
    lab.dhcp_delay, lab.dhcp_lease = 9.0, 20
    if not lab.pump_until(lambda: lab.dhcp_done, 180.0):
        print("FAIL dhcp: гость не получил аренду")
        return 1
    waited = lab.dhcp_acks[0][0] - lab.dhcp_first
    check(waited >= 9.0 and lab.dhcp_requests >= 3,
          f"аренда через {waited:.1f} с после первого запроса ({lab.dhcp_requests} запросов гостя)",
          f"аренда через {waited:.1f} с, запросов {lab.dhcp_requests}")
    ok = wait_guest(lab, lab.client(10), first, attempts=60)
    check(ok, f"сервер ядра отвечает на адресе аренды {first}", f"на {first} ответа нет")

    lab.dhcp_renumber = second
    if not lab.pump_until(lambda: lab.dhcp_acks[-1][1] == second, 60.0):
        print(f"FAIL dhcp: гость не получил новый адрес (выдано: {lab.dhcp_acks})")
        return 1
    lab.guest_ip = second
    start = time.monotonic()
    ok = wait_guest(lab, lab.client(11), second, attempts=60)
    took = time.monotonic() - start
    check(ok, f"после NAK и новой аренды сервер отвечает на {second} через {took:.1f} с",
          f"на новом адресе {second} ответа нет")
    old = get(lab, lab.client(12), first, timeout=3.0)
    check(old is None, f"на старом адресе {first} не отвечает", f"старый адрес {first} ответил: {old and old[0]}")
    return 1 if failures else 0


def slowloris(lab):
    """Медленные заголовки (FAILURES С6) без NAT: 6 адресов по 3 соединения
    шлют заголовок по байту раз в 0,4 с и не заканчивают. Ядро закрывает их
    не позже срока заголовков (5 с; пока заняты больше 3/4 обработчиков —
    1 с) плюс ожидание в очереди приёма, честные клиенты с других адресов
    обслуживаются во время атаки сразу."""
    check, failures = checker(f"slowloris ({lab.mode})")
    if not wait_guest(lab, lab.client(250), lab.guest_ip):
        print(f"FAIL slowloris ({lab.mode}): гость не ответил на /healthz")
        return 1
    # Пачками по 6 (по одному с адреса): полуоткрытых пул держит не больше
    # половины.
    opened = {}
    for k in range(3):
        batch = []
        for a in range(6):
            c = lab.conn(lab.client(100 + a))
            c.syn()
            batch.append(c)
        lab.pump(0.3)
        for c in batch:
            if c.rcv_nxt is not None and not c.reset:
                c.send_tcp(ACK)
                c.established = True
                c.send(b"GET / HTTP/1.1\r\n")
                opened[c] = time.monotonic()
    closed = {}
    honest = []
    start = time.monotonic()
    next_honest = start + 1.0
    while time.monotonic() - start < 9.0:
        for c, t in opened.items():
            if c in closed:
                continue
            if c.reset or c.fin:
                closed[c] = time.monotonic() - t
                continue
            c.send(b"X")
        if time.monotonic() >= next_honest and len(honest) < 5:
            t0 = time.monotonic()
            r = get(lab, lab.client(200 + len(honest)), lab.guest_ip, timeout=3.0)
            honest.append((r and r[0], time.monotonic() - t0))
            next_honest = time.monotonic() + 1.0
        lab.pump(0.4)
    for c, t in opened.items():
        if c not in closed and (c.reset or c.fin):
            closed[c] = time.monotonic() - t
    longest = max(closed.values(), default=0.0)
    if os.environ.get("NETLAB_DEBUG"):
        print("closed after:", sorted(round(v, 1) for v in closed.values()))
    check(len(opened) > 0 and len(closed) == len(opened) and longest <= 8.0,
          f"{len(opened)} медленных соединений (из 18) закрыты, самое долгое — {longest:.1f} с",
          f"медленные: открыто {len(opened)}, закрыто {len(closed)}, самое долгое {longest:.1f} с")
    good = [h for h in honest if h[0] == 200]
    check(len(good) == len(honest) == 5 and max(h[1] for h in honest) < 3.0,
          f"честные клиенты во время атаки: {len(good)} из 5 ответов 200, самый долгий {max(h[1] for h in honest):.2f} с",
          f"честные клиенты: {honest}")
    for c in opened:
        c.close()
    return 1 if failures else 0


def tlsseats(lab):
    """Терминатор TLS занят чужими адресами, а новый клиент обязан получить
    ответ. TLS_CASE — чем занят:
      seats    все места (MAX_CONNS, 160): по одному соединению keep-alive с
               адреса, запрос раз в 10 с. Уступает тот, кто дольше всех молчит
               между запросами; начатый запрос и поток событий — нет.
      many     мест больше, чем адресов: новые клиенты обслужены и никто из
               чужих не вытеснен;
      heap     то же, что seats, но куча ядра терминатора кончается раньше мест; запрос раз
               в 3 с — чаще, чем входная точка закрывает молчащие (5 с).
      events   по потоку событий с адреса: между запросами не ждёт никто.
      streams  потоками событий HTTP/2 с нескольких адресов: мест много,
               кончаются соединения с входной точкой;
      tunnels  без TLS, по потоку событий с адреса: туннели не должны занимать
               кучу программы целиком."""
    case = os.environ.get("TLS_CASE", "seats")
    check, failures = checker(f"tlsseats {case} ({lab.mode})")
    if not wait_guest(lab, lab.client(250), lab.guest_ip, APP_PORT, "/"):
        print(f"FAIL tlsseats ({lab.mode}): программа не ответила")
        return 1
    count = int(os.environ.get("TLS_SEATS", "160"))
    if case == "tunnels":
        return program_tunnels(lab, check, failures, count)
    events = TlsH1(lab, lab.client(240))
    if not events.connect():
        check(False, "", "соединение TLS не установлено")
        return 1
    events.begin("/sse?gap=3&n=1000")
    if case == "streams":
        return tls_streams(lab, check, failures, events)
    # Чужие адреса: сначала открываются, потом запросы по кругу. Номера 201–250 —
    # новых клиентов.
    held, due, left = {}, {}, []
    # Тысяча адресов — реже: 100 запросов в секунду под эмуляцией — перегрузка,
    # и отказывает уже входная точка. Молчащих терминатор закрывает через 75 с.
    pause = max(10, count // 20)

    def crowd(n):
        return lab.client(n if n <= 200 else n + 100)

    def answer(c):
        """Код последнего ответа."""
        return bytes(c.read()[9:12]).decode("latin-1") or "нет"

    def attack():
        """Запросы, которым пора; закрытое соединение открывается заново."""
        for n in range(1, count + 1):
            if n in held and held[n].gone():
                left.append(answer(held[n]))
                held.pop(n).tcp.close()
            if n in held and time.monotonic() >= due[n]:
                held[n].begin("/sse?gap=3&n=1000" if case == "events" else "/")
                due[n] = time.monotonic() + {"events": 3600, "heap": 3}.get(case, pause)
        lab.pump(0.05)

    def take(numbers):
        """Открывает соединения с адресов `numbers` одновременно."""
        fresh = {n: TlsH1(lab, crowd(n)) for n in numbers}
        for c in fresh.values():
            c.tcp.syn()
        end = time.monotonic() + 10
        while fresh and time.monotonic() < end:
            lab.pump(0.02)
            for n in [n for n, c in fresh.items() if c.step()]:
                held[n], due[n] = fresh.pop(n), 0.0
            for n in [n for n, c in fresh.items() if c.gone()]:
                fresh.pop(n).tcp.close()
        for c in fresh.values():
            c.tcp.close()

    t0 = time.monotonic()
    for _ in range(3):
        missing = [n for n in range(1, count + 1) if n not in held]
        for i in range(0, len(missing), 16):
            take(missing[i:i + 16])
            attack()
    alive = sum(not c.gone() for c in held.values())
    print(f"     чужих соединений {alive} из {count} за {time.monotonic() - t0:.0f} с")
    if case != "heap":
        check(alive >= count - 2, "все места заняты чужими адресами", f"занято только {alive} мест из {count}")
    if case == "events":
        # Чтобы чужие потоки стали долгими (LONG терминатора — 10 с).
        end = time.monotonic() + 12
        while time.monotonic() < end:
            attack()
    if case == "many":
        # Ушедших не возвращать: иначе вытеснения не видно.
        before = set(held)
        result = tls_newcomers(lab, check, failures, events, attack, lambda: None)
        kept = sum(n in held and not held[n].gone() for n in before)
        why = collections.Counter(left + [answer(c) for c in held.values() if c.gone()])
        check(kept == len(before), f"никто не вытеснен: {kept}",
              f"осталось {kept} из {len(before)}, последний ответ ушедшим: {dict(why)}")
        return result or len(failures)
    return tls_newcomers(lab, check, failures, events, attack,
                         lambda: take([m for m in range(1, count + 1) if m not in held]))


def tls_streams(lab, check, failures, events):
    """Случай streams: TLS_ADDRS адресов по два соединения HTTP/2, в каждом 40
    потоков событий."""
    conns = []
    for i in range(int(os.environ.get("TLS_ADDRS", "8")) * 2):
        c = TlsH2(lab, lab.client(1 + i // 2))
        if c.connect(20.0):
            conns.append(c)
            for k in range(40):
                c.get(1 + 2 * k, "/sse?gap=3&n=1000")
        lab.pump(0.1)

    def attack():
        for c in conns:
            if not c.tcp.reset and not c.tcp.fin:
                c.poll()
        lab.pump(0.05)

    end = time.monotonic() + 8
    while time.monotonic() < end:
        attack()
    codes = [v for c in conns for v in c.status.values()]
    print(f"     соединений {len(conns)}, потоков принято {codes.count(200)}, отказано {len(codes) - codes.count(200)}")
    check(codes.count(200) >= 10, "потоки HTTP/2 открыты", f"потоки не открылись: {codes[:8]}")
    return tls_newcomers(lab, check, failures, events, attack, lambda: None)


def program_tunnels(lab, check, failures, count):
    """`count` адресов держат по потоку событий прямо у входной точки; новому
    адресу — страница, поток событий и WebSocket с эхом."""
    held = []
    for n in range(1, count + 1):
        c = lab.conn(lab.client(n), dport=APP_PORT)
        if c.connect():
            c.begin("/sse?gap=3&n=1000")
        held.append(c)
    lab.pump(4.0)
    alive = sum(b"data:" in bytes(c.data) and not c.reset for c in held)
    check(alive == count, f"потоков событий с разных адресов: {alive}", f"открыто {alive} потоков из {count}")
    for path, want in (("/", b" 200 "), ("/sse?gap=1&n=1000", b"data:")):
        c = lab.conn(lab.client(count + 1), dport=APP_PORT)
        c.connect()
        c.begin(path)
        lab.pump_until(lambda: want in bytes(c.data) or c.reset, 10)
        check(want in bytes(c.data), f"новый клиент: {path.partition('?')[0]}", f"новый клиент, {path}: {bytes(c.data)[:80]}")
        c.close()
    ws = lab.conn(lab.client(count + 2), dport=APP_PORT)
    ws.connect()
    ws.send(b"GET /ws HTTP/1.1\r\nHost: t\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
            b"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n")
    lab.pump_until(lambda: b"hello" in bytes(ws.data) or ws.reset, 10)
    # Кадр текста с маской из нулей.
    ws.send(b"\x81\x84\0\0\0\0ping")
    lab.pump_until(lambda: b"ping" in bytes(ws.data) or ws.reset, 10)
    check(b" 101 " in bytes(ws.data) and b"ping" in bytes(ws.data), "новый WebSocket: 101 и эхо",
          f"новый WebSocket: {bytes(ws.data)[:80]}")
    return 1 if failures else 0


def tls_newcomers(lab, check, failures, events, attack, refill):
    """Десять новых клиентов, запрос на 8 с и поток событий `events` — пока
    `attack` держит терминатор занятым, а `refill` возвращает потерянные места."""

    codes, times = [], []
    slow = TlsH1(lab, lab.client(241))
    slow_ok = slow.connect(20.0)
    if slow_ok:
        slow.begin("/work?ms=8000")
    for n in range(10):
        attack()
        t = time.monotonic()
        c = TlsH1(lab, lab.client(201 + n))
        codes.append(c.get("/") if c.connect(20.0) else None)
        times.append(time.monotonic() - t)
        c.tcp.close()
        # Потерявший место возвращается.
        refill()
    check(codes == [200] * 10,
          f"новые клиенты: 10 ответов из 10, дольше всех {max(times):.1f} с",
          f"новые клиенты: {codes}")
    if slow_ok:
        lab.pump_until(lambda: b"\r\n\r\n" in slow.read() or slow.gone(), 30)
    check(slow_ok and b" 200 " in slow.buf, "начатый запрос на 8 с закончен", f"начатый запрос: {slow.buf[:80]}")
    before = events.read().count(b"data:")
    lab.pump(4.0)
    after = events.read().count(b"data:")
    check(after > before and not events.gone(), f"поток событий жив: {after}", f"поток событий оборван: {before}, {after}")
    return 1 if failures else 0


DEBUG = os.environ.get("NETLAB_DEBUG") == "1"


class Relay(Conn):
    """Соединение хоста, переданное гостю с адреса клиента стенда: данные
    хоста — сегментами не больше MSS в пределах окна гостя, повтор с
    неподтверждённого места через секунду без продвижения (канал через UDP на
    хосте почти без потерь, но гость может отбросить сегмент сверх окна)."""

    MSS = 1400

    def __init__(self, lab, src, port, dport, sock):
        super().__init__(lab, src, port, 65535, dport)
        self.sock = sock
        self.out = bytearray()  # от snd_una: отправлено (sent) и ещё нет
        self.snd_una = None
        self.sent = 0
        self.peer_window = 0
        self.progress = time.monotonic()
        self.host_eof = self.fin_sent = self.host_shut = self.done = False
        self.delivered = 0

    def segment(self, seq, ack, flags, payload):
        if DEBUG:
            print(f"relay {self.src}:{self.port} <- seq={seq} ack={ack} flags={flags:#x} "
                  f"len={len(payload)} win={self.peer_window} rcv_nxt={self.rcv_nxt} "
                  f"una={self.snd_una} sent={self.sent} out={len(self.out)}", file=sys.stderr, flush=True)
        if flags & SYN and flags & ACK and not self.established:
            super().segment(seq, ack, flags, payload)
            self.snd_una = self.seq
            self.send_tcp(ACK)
            self.established = True
            return
        if payload and self.rcv_nxt is not None:
            # Повтор, начатый до rcv_nxt, но длиннее принятого (гость склеил
            # сегменты при повторе): берём новый хвост.
            off = (self.rcv_nxt - seq) & 0xFFFFFFFF
            if 0 < off < 1 << 31 and off < len(payload):
                payload, seq = payload[off:], self.rcv_nxt
        if self.established and flags & ACK and not flags & RST:
            acked = (ack - self.snd_una) & 0xFFFFFFFF
            limit = self.sent + (1 if self.fin_sent else 0)
            if 0 < acked <= limit:
                data = min(acked, len(self.out))
                del self.out[:data]
                self.sent -= data
                self.snd_una = ack
                self.progress = time.monotonic()
            # Наши подтверждения — с номером после отправленного: с прежним
            # номером гость сочтёт их вне окна и не примет.
            self.seq = (self.snd_una + self.sent + (1 if self.fin_sent else 0)) & 0xFFFFFFFF
        super().segment(seq, ack, flags, payload)

    def pump(self):
        if self.reset:
            self.finish()
            return
        if self.delivered < len(self.data):
            try:
                self.sock.sendall(bytes(self.data[self.delivered:]))
            except OSError:
                self.close()
                self.finish()
                return
            self.delivered = len(self.data)
        if self.fin and not self.host_shut:
            self.host_shut = True
            try:
                self.sock.shutdown(socket.SHUT_WR)
            except OSError:
                pass
        if not self.established:
            if time.monotonic() - self.progress > 10:
                self.close()
                self.finish()
            return
        now = time.monotonic()
        if self.sent and now - self.progress > 1.0:
            self.sent = 0  # повтор с неподтверждённого места
            self.progress = now
        window = max(self.peer_window, 0)
        while self.sent < len(self.out) and self.sent < window:
            chunk = bytes(self.out[self.sent:self.sent + min(self.MSS, window - self.sent)])
            self.seq = (self.snd_una + self.sent) & 0xFFFFFFFF
            self.send_tcp(PSH | ACK, chunk)
            self.sent += len(chunk)
        self.seq = (self.snd_una + self.sent) & 0xFFFFFFFF
        if self.host_eof and not self.out and not self.fin_sent:
            self.seq = self.snd_una
            self.send_tcp(FIN | ACK)
            self.fin_sent = True
            self.seq = (self.snd_una + 1) & 0xFFFFFFFF
        if self.fin_sent and self.fin and not self.out:
            self.finish()

    def finish(self):
        if not self.done:
            self.done = True
            self.lab.conns.pop((self.src, self.port), None)
            self.sock.close()


def serve(lab):
    """Сеть `wsos dev --net lab`: работает, пока не убьют."""
    import select
    forwards = []
    for item in os.environ.get("NETLAB_FORWARD", "").split(","):
        if not item:
            continue
        host, _, guest = item.partition("=")
        haddr, _, hport = host.rpartition(":")
        ls = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        ls.bind((haddr or "127.0.0.1", int(hport)))
        ls.listen(64)
        ls.setblocking(False)
        forwards.append((ls, int(guest)))
    clients = max(1, int(os.environ.get("NETLAB_CLIENTS", "4")))
    turn = 0
    relays = []
    print(f"netlab serve: гость {lab.guest_ip}, клиенты {lab.client(10)}…{lab.client(9 + clients)}, "
          + ", ".join(f"{ls.getsockname()[1]} → {g}" for ls, g in forwards), flush=True)
    lab.sock.setblocking(False)
    while True:
        want = [lab.sock] + [ls for ls, _ in forwards]
        want += [r.sock for r in relays if r.established and not r.host_eof and len(r.out) < 1 << 20]
        ready, _, _ = select.select(want, [], [], 0.05)
        for s in ready:
            if s is lab.sock:
                while True:
                    try:
                        frame, _ = lab.sock.recvfrom(4096)
                    except (BlockingIOError, InterruptedError):
                        break
                    lab.handle(frame)
                continue
            fwd = next((g for ls, g in forwards if ls is s), None)
            if fwd is not None:
                try:
                    sock, _ = s.accept()
                except BlockingIOError:
                    continue
                src = lab.client(10 + turn % clients)
                turn += 1
                lab.next_port = lab.next_port + 1 if lab.next_port < 65000 else 40001
                relay = Relay(lab, src, lab.next_port, fwd, sock)
                lab.conns[(src, lab.next_port)] = relay
                relay.syn()
                relays.append(relay)
                continue
            relay = next(r for r in relays if r.sock is s)
            try:
                data = s.recv(65536)
            except OSError:
                data = b""
            if data:
                relay.out += data
            else:
                relay.host_eof = True
        for r in relays:
            r.pump()
        relays = [r for r in relays if not r.done]


def pmtu(lab):
    """MTU пути: узкое звено между стендом и гостем (туннель, PPPoE). Гость
    отправляет пакеты по 1500 байт с DF (IPv4) или без дробления (IPv6);
    звено их отбрасывает и отвечает ICMP. Ядро уменьшает MSS соединения и
    повторяет неподтверждённое: BIG.BIN доходит целым по обоим протоколам.
    Подделка — сообщение о соединении, которого нет, — без действия."""
    check, failures = checker("pmtu")
    if not wait_guest(lab, lab.client(250), lab.guest_ip):
        print("FAIL pmtu: гость не ответил на /healthz")
        return True
    slaac = slaac_address(PREFIX6, lab.guest_mac)
    lab.guest6.add(slaac)
    v6client = "2001:db8:2::100"
    # Первый ping узнаёт MAC клиента IPv6 (NDP).
    lab.ping(v6client, 1, slaac)
    lab.pump(1.2)
    clients = {4: (lab.client(201), lab.guest_ip), 6: (v6client, slaac)}

    def big(family):
        src, dst = clients[family]
        c = lab.conn(src, dst=dst)
        r = c.request("/BIG.BIN", 300.0) if c.connect(5.0) else None
        c.close()
        return r

    ref = {}
    for family in (4, 6):
        ref[family] = big(family)
        r = ref[family]
        check(r and r[0] == 200 and len(r[2]) >= 1 << 20,
              f"IPv{family} без узкого звена: BIG.BIN {len(r[2]) >> 20 if r else 0} МиБ, пакеты до "
              f"{lab.max_tcp[family]} байт",
              f"IPv{family} без узкого звена: {r[0] if r else 'нет ответа'}")
    if failures:
        return failures
    base = metrics(lab)
    lab.link_mtu = {4: 1400, 6: 1280}
    lab.max_tcp = {4: 0, 6: 0}
    for family in (4, 6):
        t = time.monotonic()
        r = big(family)
        took = time.monotonic() - t
        check(r and r[0] == 200 and r[2] == ref[family][2],
              f"IPv{family} через звено MTU {lab.link_mtu[family]}: BIG.BIN цел за {took:.1f} с, "
              f"ICMP гостю {lab.too_big[family]}, пакеты до {lab.max_tcp[family]} байт",
              f"IPv{family} через звено MTU {lab.link_mtu[family]}: "
              f"{(r[0], len(r[2])) if r else 'нет ответа'}, ICMP гостю {lab.too_big[family]}")
        check(0 < lab.max_tcp[family] <= lab.link_mtu[family] and lab.too_big[family] > 0,
              f"IPv{family}: после ICMP пакеты не длиннее звена",
              f"IPv{family}: пакеты до {lab.max_tcp[family]}, ICMP {lab.too_big[family]}")
    # Подделка: сообщение о соединении, которого нет (порт клиента не открыт).
    fake = ip_header(lab.guest_ip, lab.client(202), 6, 20) + struct.pack("!HHI", GUEST_PORT, 9, 12345)
    body = struct.pack("!BBHHH", 3, 4, 0, 0, 576) + fake
    lab.send_ip(ROUTER4, 1, body[:2] + struct.pack("!H", checksum(body)) + body[4:])
    lab.pump(0.5)
    lab.link_mtu = {4: 0, 6: 0}
    after = metrics(lab)
    applied = after.get("icmp_pmtu_applied", 0) - base.get("icmp_pmtu_applied", 0)
    ignored = after.get("icmp_pmtu_ignored", 0) - base.get("icmp_pmtu_ignored", 0)
    check(applied >= 2 and ignored >= 1,
          f"метрики: MSS уменьшен {applied} раз, отброшено сообщений {ignored} (в том числе подделка)",
          f"метрики: icmp_pmtu_applied {applied}, icmp_pmtu_ignored {ignored}")
    black_hole(lab, check, clients, ref)
    return failures


def black_hole(lab, check, clients, ref):
    """Чёрная дыра MTU: то же звено, но ICMP до гостя не доходит. Ядро само
    уменьшает MSS после таймаутов подряд (`Socket::lower_mss`), BIG.BIN доходит
    целым; проб полного размера — единицы. Звено снова широкое — то же
    соединение возвращается к полным сегментам."""
    lab.link_silent = True
    for family in (4, 6):
        base = metrics(lab)
        lab.link_mtu = {4: 1400, 6: 1280}
        lab.max_tcp, lab.too_big = {4: 0, 6: 0}, {4: 0, 6: 0}
        src, dst = clients[family]
        c = lab.conn(src, dst=dst)
        r, stall, t = None, 0.0, time.monotonic()
        if c.connect(5.0):
            start = c.begin("/BIG.BIN")
            # Простой — до данных сверх того, что прошло мелким пакетом.
            lab.pump_until(lambda: c.reset or len(c.data) > 16384, 60.0)
            stall = time.monotonic() - t
            lab.pump_until(lambda: c.complete(start), 300.0)
            r = c.result(start)
        took = time.monotonic() - t
        check(r and r[0] == 200 and r[2] == ref[family][2],
              f"IPv{family}, звено MTU {lab.link_mtu[family]} без ICMP: BIG.BIN цел за {took:.1f} с, данные пошли "
              f"через {stall:.1f} с, отброшено {lab.too_big[family]}, пакеты до {lab.max_tcp[family]} байт",
              f"IPv{family}, звено MTU {lab.link_mtu[family]} без ICMP: {(r[0], len(r[2])) if r else 'нет ответа'}, "
              f"принято {len(c.data)}, отброшено {lab.too_big[family]}")
        check(stall < 10, f"IPv{family}: простой меньше 10 с", f"IPv{family}: простой {stall:.1f} с")
        lab.link_mtu = {4: 0, 6: 0}
        t = time.monotonic()
        while r and lab.max_tcp[family] < 1500 and time.monotonic() - t < 90:
            lab.pump(0.5)
            start = len(c.data)
            r = c.request("/BIG.BIN", 60.0)
        check(r and r[2] == ref[family][2] and lab.max_tcp[family] == 1500,
              f"IPv{family}: звено снова широкое — полные сегменты вернулись через {time.monotonic() - t:.1f} с",
              f"IPv{family}: пакеты до {lab.max_tcp[family]}, ответ {r[0] if r else 'нет'}")
        c.close()
        after = metrics(lab)
        lowered, probes, raised = (after.get(k, 0) - base.get(k, 0)
                                   for k in ("tcp_mtu_lowered", "tcp_mtu_probes", "tcp_mtu_raised"))
        check(1 <= lowered <= 2 and 1 <= probes <= 5 and raised >= 1,
              f"IPv{family}: MSS уменьшен {lowered} раз, проб {probes}, возвращён {raised}",
              f"IPv{family}: tcp_mtu_lowered {lowered}, tcp_mtu_probes {probes}, tcp_mtu_raised {raised}")
    lab.link_silent = False


def main():
    commands = {"guard": guard, "fair": fair, "sharedport": sharedport, "sharedtls": sharedtls, "sharedh2": sharedh2, "loss": loss, "ipv6": ipv6, "ipv6app": ipv6app, "dhcp6": dhcp6,
                "pmtu": pmtu,
                "keepalive": keepalive, "synflood": synflood, "scanners": scanners, "dhcp": dhcp, "slowloris": slowloris,
                "tlsseats": tlsseats,
                "serve": serve}
    if len(sys.argv) != 5 or sys.argv[1] not in commands or sys.argv[2] not in MODES:
        sys.exit(__doc__)
    lab = Lab(sys.argv[2], int(sys.argv[3]), int(sys.argv[4]))
    sys.exit(1 if commands[sys.argv[1]](lab) else 0)


if __name__ == "__main__":
    main()
