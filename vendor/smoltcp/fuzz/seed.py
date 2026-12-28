"""Начальный корпус фаззера TCP: рукопожатие, передача, закрытие, потери,
повторы, пачки кадров, cookies, SACK, TSO, режимы сокетов, IPv4 и IPv6. Команды — `run` в
fuzz_targets/tcp.rs.
    python3 seed.py corpus/"""
import os, sys

UP = 0x80    # к серверу (для программ — действует клиент)
FLAG = 0x10  # второй смысл команды
HOLD = 0x40  # стек займётся кадрами позже

def connect(v6): return bytes([FLAG if v6 else 0])
def wait(ms): return bytes([1, min(255, int((ms * 8) ** 0.5) + 1)])
def one(to): return bytes([2 | to])
def all_(to): return bytes([2 | FLAG | to])
def drop(to): return bytes([4 | to])
def again(to, at): return bytes([5 | to, at])
def swap(to, at): return bytes([6 | to, at])
def corrupt(to, pick, *edits):
    """Копия кадра с правками (место, XOR), не больше четырёх."""
    out = bytes([7 | to, pick, len(edits) - 1])
    return out + b"".join(bytes([at & 255, at >> 8, x]) for at, x in edits)
# Поле на границе (`aimed`): номер у начала окна, у его края, конец кадра у
# края; подтверждение у начала неподтверждённого и у конца отправленного; окно,
# MSS и масштаб окна в SYN.
NEXT, EDGE, TAIL, ACKED, SENT, WINDOW, MSS, SCALE = range(8)
BARE, RST, FIN, SYN = 8, 0x10, 0x20, 0x30
def aim(to, kind, near=0, pick=0, instead=False):
    return bytes([8 | to | (FLAG if instead else 0), pick, kind, near & 255])
def foreign(to, v6, body): return bytes([9 | to | (FLAG if v6 else 0), len(body)]) + body
def send(who, i, n): return bytes([11 | who, i, n // 32])
def close(i): return bytes([12 | UP, i])
def finish(i):
    """Закрывает сервер."""
    return bytes([12 | FLAG, i])
def abort(who, i): return bytes([12 | who | (FLAG if who else 0), i])
def mtu(i, n): return bytes([13, i, n // 8])
def cookies(on): return bytes([14 | (FLAG if on else 0)])
def mode(nodelay=False, keep=0, more=0):
    """Режим сокета: keep-alive через 2**(keep-1) с, разрыв ещё через 1 + more."""
    return nodelay | keep << 1 | more << 3
def set_mode(who, i, m): return bytes([14 | 0x20 | who, i, m])
def sack(to, *blocks):
    """Блоки (начало, длина) от номера подтверждения, до 4095."""
    edge = lambda n: bytes([n >> 4, 4, n & 15])
    return bytes([15 | to, len(blocks) - 1]) + b"".join(edge(a) + edge(n) for a, n in blocks)
OPEN, ACK, DATA, LAST, RESET, SYNACK, REPLY = range(7)
def stranger(i, what, a=0, b=0, far=False):
    """Чужой узел в своём соединении i: a — сдвиг места, при far шагом 64;
    b — длина, делённая на 5, или окно (и масштаб) из списка."""
    return bytes([3, i | what << 2 | (0x20 if far else 0), a & 255, b])
def hold(cmd): return bytes([cmd[0] | HOLD]) + cmd[1:]

def trip(n=1): return (all_(UP) + all_(0)) * n
# Какой сокет пула принял соединение, сценарий не знает: шлют все.
def serve(n): return b"".join(send(0, i, n) for i in range(4))
def opened(v6): return connect(v6) + trip(4)

def scenarios(v6):
    start = opened(v6)
    syn = bytes([6]) + (50000).to_bytes(2, "big") + (80).to_bytes(2, "big") + bytes([0, 0, 1, 0]) + bytes(4) \
        + bytes([0x60, 2, 0x20, 0, 0, 0, 0, 0, 2, 4, 5, 0xB4])
    tcp = 54 if v6 else 34
    yield "handshake", start
    yield "request", start + send(UP, 0, 512) + trip(2) + serve(4096) + trip(4)
    yield "close", start + send(UP, 0, 512) + trip(2) + serve(2048) + trip(3) + close(0) + trip(4)
    yield "bulk-up", start + (send(UP, 0, 8000) + trip(2)) * 5
    yield "bulk-down", start + (serve(8000) + trip(2)) * 5
    yield "lost-syn", connect(v6) + trip(2) + drop(UP) + wait(1500) + trip(4) + send(UP, 0, 512) + trip(2)
    yield "lost-data", start + (serve(8000) + trip(2)) * 2 + serve(8000) + drop(0) + trip(6) + wait(1000) + trip(3)
    yield "lost-ack", start + serve(4096) + all_(0) + drop(UP) + wait(1000) + trip(3)
    yield "lost-fin", start + close(0) + drop(UP) + wait(1500) + trip(4)
    end = b"".join(hold(finish(i)) for i in range(4))
    yield "server-close", start + send(UP, 0, 512) + trip(2) + serve(4096) + end + trip(5)
    # Получатель без начала данных отбрасывает и FIN.
    yield "server-close-lost", start + b"".join(hold(send(0, i, 2048)) for i in range(4)) + end \
        + trip(0) + wait(1) + drop(0) + trip(5)
    yield "close-lost", start + hold(send(UP, 0, 2048)) + close(0) + drop(UP) + trip(5)
    yield "both-close", start + hold(send(UP, 0, 512)) + hold(close(0)) + end + trip(5)
    yield "reorder", start + serve(8000) + swap(0, 2) + one(0) * 2 + trip(3)
    yield "duplicate", start + send(UP, 0, 4096) + again(UP, 0) + again(UP, 1) + trip(3)
    yield "batch", start + send(UP, 0, 4096) + hold(again(UP, 1)) + hold(again(UP, 0)) + hold(again(UP, 1)) \
        + one(UP) + trip(3)
    yield "batch-fin", start + hold(send(UP, 0, 2048)) + close(0) + hold(again(UP, 1)) + hold(again(UP, 0)) \
        + all_(UP) + trip(4)
    yield "abort", start + serve(4096) + abort(UP, 0) + trip(2)
    yield "server-abort", start + send(UP, 0, 512) + trip(1) + b"".join(abort(0, i) for i in range(4)) + trip(3)
    yield "many", b"".join(connect(v6 ^ bool(i & 1)) for i in range(6)) + trip(5) \
        + b"".join(send(UP, i, 1024) for i in range(6)) + trip(3) + serve(2048) + trip(3)
    yield "path-mtu", start + (serve(8000) + trip(2)) * 2 + serve(8000) \
        + b"".join(mtu(i, 1280) for i in range(4)) + trip(4)
    yield "window", start + serve(8000) + all_(0) + corrupt(UP, 0, (tcp + 14, 0xFF), (tcp + 15, 0xFF)) + trip(4)
    yield "options", start + b"".join(set_mode(0, i, mode(True, 2, 1)) for i in range(4)) \
        + set_mode(UP, 0, mode(True, 1)) + send(UP, 0, 320) + send(UP, 0, 320) + serve(2048) + trip(3) \
        + wait(1500) + trip(2) + set_mode(UP, 0, mode()) + wait(1500) + trip(2)
    yield "silence", start + set_mode(0, 0, mode(keep=1)) + set_mode(UP, 0, mode(keep=1)) + serve(4096) \
        + drop(0) * 4 + wait(3000) + trip(3)
    # RST рядом с точным номером и у края окна соединения не рвёт. После каждого
    # — обмен: кадр к уже закрытому сокету проверку снимает.
    near = [aim(to, at | BARE | RST, n) for to in (UP, 0) for at, n in
            ((NEXT, -1), (NEXT, 1), (NEXT, 100), (EDGE, -1), (EDGE, 0), (EDGE, 1))]
    yield "rst-near", start + send(UP, 0, 512) + trip(2) + serve(4096) + trip(3) \
        + b"".join(a + send(UP, 0, 64) + serve(64) + trip(2) for a in near)
    yield "rst-exact", start + serve(4096) + trip(2) + aim(UP, NEXT | BARE | RST) + trip(2)
    yield "ack-beyond", start + serve(8000) + aim(UP, SENT, 1) + aim(UP, SENT, 100) + aim(UP, ACKED, -1) \
        + aim(UP, SENT | BARE, 1) + trip(4)
    yield "window-edge", start + (serve(8000) + b"".join(aim(0, at, n) for at in (EDGE, TAIL) for n in (1, 0, -1))
                                  + trip(2)) * 2
    yield "outside", start + serve(8000) + aim(0, EDGE, 1) + aim(0, EDGE | FIN, 1) + aim(0, NEXT | SYN) + trip(4)
    # Окно заполнено до края вместе с FIN, и в той же пачке кадр, который тянется за край.
    yield "fin-full", start + send(UP, 0, 8000) + hold(one(UP)) * 2 + hold(aim(UP, TAIL | FIN)) \
        + hold(aim(UP, EDGE, -10)) + all_(UP) + trip(4)
    yield "fin-edge", start + serve(8000) + aim(0, TAIL | FIN) + aim(0, TAIL | FIN, 1) + trip(4)
    for n, mss in enumerate((0, 1, 47, 48, 49, 64, 88, 536)):
        # MSS клиента в SYN и сервера в SYN|ACK.
        yield f"mss-{mss}", connect(v6) + trip(1) + aim(UP, MSS, n, instead=True) + all_(UP) \
            + aim(0, MSS, n, instead=True) + trip(3) + send(UP, 0, 2048) + serve(2048) + trip(4)
    yield "scale", connect(v6) + trip(1) + aim(UP, SCALE, 14, instead=True) + trip(3) + send(UP, 0, 2048) \
        + serve(4096) + trip(4)
    yield "foreign-syn", foreign(UP, v6, syn) + start + send(UP, 0, 512) + trip(3)
    # Рукопожатие чужого: SYN, ответ на ARP или NDP, SYN|ACK, ACK.
    i = int(v6)
    def opened_by(i, mss=0, window=5):
        # На первый кадр сервер ответит, только узнав адрес соседа: cookie не ждёт.
        return stranger(i, ACK) + wait(1000) + stranger(i, OPEN, mss, window) + wait(100) + stranger(i, REPLY)
    met = opened_by(i)
    yield "stranger", met + stranger(i, DATA, 0, 60) + serve(1024) + stranger(i, REPLY) + stranger(i, LAST, 0, 10) \
        + wait(300) + stranger(i, REPLY) + wait(300) + stranger(i, REPLY)
    # Дыра, перекрытие с обеих сторон, повтор начала, кадр за окном.
    yield "stranger-holes", met + stranger(i, DATA, 10, 40, True) + stranger(i, DATA, 5, 20, True) \
        + stranger(i, DATA, -3, 100) + stranger(i, DATA, 0, 200) + stranger(i, DATA, -100, 255) \
        + stranger(i, DATA, 60, 255, True) + stranger(i, DATA, 0, 255) * 6
    # FIN перед дырой.
    yield "stranger-early-fin", met + stranger(i, LAST, 100, 20) + stranger(i, DATA, 0, 10) + stranger(i, DATA, 0, 10) \
        + stranger(i, REPLY) + wait(300) + stranger(i, REPLY)
    # Программа не читает, и последний кадр с FIN в окно не помещается.
    yield "stranger-cut-fin", met + b"".join(hold(stranger(i, DATA, n, 255, True)) for n in (0, 19, 38)) \
        + stranger(i, LAST, 57, 255, True) + stranger(i, DATA, 0, 255) * 2 + stranger(i, REPLY)
    yield "stranger-window", met + serve(8000) + b"".join(
        stranger(i, ACK, 0, n) + wait(300) for n in (3, 0, 1, 2, 4, 0, 7)) + wait(3000)
    # Окно забрано, пока данные в пути, и частичные подтверждения.
    yield "stranger-shrink", met + serve(4000) + stranger(i, ACK, 1, 0, True) + wait(1500) + stranger(i, ACK, -5, 2) \
        + wait(3000) + stranger(i, ACK, 100, 5) + wait(1500) + stranger(i, REPLY)
    for n in range(8):
        yield f"stranger-mss-{n}", opened_by(i, n, 5 | (n % 3) << 3) + serve(4096) + (stranger(i, REPLY) + wait(300)) * 3
    yield "stranger-again", met + stranger(i, OPEN) + stranger(i, SYNACK) + stranger(i, RESET, 1) + stranger(i, RESET) \
        + met + stranger(i, DATA, 0, 60) + serve(512) + stranger(i, REPLY)
    # Тот же порт у клиента и у чужого.
    yield "stranger-beside", start + met + send(UP, 0, 512) + stranger(i, DATA, 0, 100) + serve(2048) + trip(2) \
        + stranger(i, REPLY) + stranger(i, RESET) + send(UP, 0, 512) + trip(3)
    # Чужие заняли все сокеты, потом ушли.
    yield "stranger-crowd", b"".join(opened_by(n) for n in range(4)) + start + send(UP, 0, 512) + trip(2) \
        + b"".join(stranger(n, RESET) for n in range(4)) + wait(1500) + trip(4) + send(UP, 0, 512) + trip(3)
    if not v6:
        yield "sack", start + serve(8000) + one(0) + sack(UP, (10, 200)) + sack(UP, (10, 100), (150, 50)) + trip(4)
        # Отчёт о том, что на самом деле потеряно.
        yield "sack-of-lost", start + serve(8000) + one(0) * 2 + drop(0) * 4 + sack(UP, (1440, 2880)) + trip(4)
        yield "sack-of-all-lost", start + serve(1024) + trip(2) + wait(100) + serve(8000) + one(0) + drop(0) * 5 \
            + sack(UP, (16, 4000)) + trip(4)

# Первый байт: cookies, TSO и режим всех сокетов. Без Nagle и с TSO — как у
# входной точки ядра.
STARTS = {
    "": 0,
    "-cookie": 1,
    "-tso": 2 | mode(nodelay=True) << 2,
    "-keep": mode(keep=1) << 2,
}

def main(out):
    os.makedirs(out, exist_ok=True)
    for v6 in (False, True):
        for name, body in scenarios(v6):
            for kind, start in STARTS.items():
                file = f"seed-{name}-{'v6' if v6 else 'v4'}{kind}"
                with open(os.path.join(out, file), "wb") as f:
                    f.write(bytes([start]) + body)
        with open(os.path.join(out, f"seed-late-cookies-{'v6' if v6 else 'v4'}"), "wb") as f:
            f.write(b"\0" + opened(v6) + cookies(True) + opened(v6) + send(UP, 1, 512) + cookies(False) + trip(3))

main(sys.argv[1])
