// HTTP-сервис на Java — проверка GraalVM native-image под профилем `native`.
// Только JDK: com.sun.net.httpserver, виртуальные потоки. Отказ в исполняемой
// памяти проверяют tools/test-native.sh и приложение на C#: поиск символов
// libc через FFM в статическом файле не работает.
//
// - GET /healthz — готовность;
// - POST /notes (текст), GET /notes — журнал заметок в файле с fsync;
// - GET /file?size=N — запись, переименование, чтение и удаление файла;
// - GET /sleep?ms=N — таймер; GET /cpu — работа в пуле ForkJoin;
// - GET /spawn — запускает программу: в WS-OS процессов нет, ответ —
//   `refused`, сервис работает дальше.
//
// Окружение: PORT (3000), DB_PATH (файл журнала), DATA_DIR (файлы).
// SIGTERM — мягкая остановка: начатые запросы дорабатывают.

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.Executors;
import java.util.concurrent.ForkJoinPool;
import java.util.stream.LongStream;

public final class Main {
    private static final List<String> notes = new ArrayList<>();
    private static FileChannel journal;
    private static Path dir;

    public static void main(String[] args) throws IOException {
        int port = Integer.parseInt(env("PORT", "3000"));
        dir = Path.of(env("DATA_DIR", "."));
        Path db = Path.of(env("DB_PATH", "notes.log"));
        load(db);
        journal = FileChannel.open(db, StandardOpenOption.CREATE, StandardOpenOption.WRITE, StandardOpenOption.APPEND);

        HttpServer server = HttpServer.create(new InetSocketAddress(port), 128);
        server.setExecutor(Executors.newVirtualThreadPerTaskExecutor());
        server.createContext("/healthz", ex -> reply(ex, 200, "ok"));
        server.createContext("/notes", Main::notes);
        server.createContext("/file", ex -> guarded(ex, () -> file(query(ex).get("size"))));
        server.createContext("/sleep", ex -> guarded(ex, () -> {
            Thread.sleep(Math.min(Long.parseLong(query(ex).getOrDefault("ms", "0")), 10_000));
            return "slept";
        }));
        server.createContext("/cpu", ex -> guarded(ex, () -> ForkJoinPool.commonPool().submit(() ->
                Long.toString(LongStream.range(0, 50_000_000).reduce(0, (s, x) -> s * 31 + x))).get()));
        server.createContext("/spawn", ex -> guarded(ex, Main::spawn));
        Runtime.getRuntime().addShutdownHook(new Thread(() -> {
            server.stop(5);
            System.out.println("java: остановлен");
        }));
        server.start();
        System.out.println("java: слушает " + port);
    }

    private static String env(String name, String fallback) {
        String v = System.getenv(name);
        return v == null ? fallback : v;
    }

    // Журнал: строка на заметку, `\` и перевод строки экранированы.
    private static void load(Path db) throws IOException {
        if (!Files.exists(db)) {
            return;
        }
        for (String line : Files.readAllLines(db, StandardCharsets.UTF_8)) {
            notes.add(line.replace("\\n", "\n").replace("\\\\", "\\"));
        }
    }

    private static void notes(HttpExchange ex) throws IOException {
        if (ex.getRequestMethod().equals("POST")) {
            String text = new String(ex.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
            String line = text.replace("\\", "\\\\").replace("\n", "\\n") + "\n";
            int id;
            synchronized (notes) {
                journal.write(ByteBuffer.wrap(line.getBytes(StandardCharsets.UTF_8)));
                journal.force(false);
                notes.add(text);
                id = notes.size();
            }
            reply(ex, 200, Integer.toString(id));
            return;
        }
        StringBuilder out = new StringBuilder("[");
        synchronized (notes) {
            for (int i = notes.size(); i > 0 && i > notes.size() - 100; i--) {
                if (out.length() > 1) {
                    out.append(',');
                }
                out.append("{\"id\":").append(i).append(",\"text\":");
                json(out, notes.get(i - 1));
                out.append('}');
            }
        }
        reply(ex, 200, out.append(']').toString());
    }

    private static void json(StringBuilder out, String s) {
        out.append('"');
        for (char c : s.toCharArray()) {
            switch (c) {
                case '"' -> out.append("\\\"");
                case '\\' -> out.append("\\\\");
                default -> {
                    if (c < 0x20) {
                        out.append(String.format("\\u%04x", (int) c));
                    } else {
                        out.append(c);
                    }
                }
            }
        }
        out.append('"');
    }

    private static String file(String size) throws IOException {
        int n = Math.min(Integer.parseInt(size), 8 << 20);
        Path tmp = dir.resolve("probe.tmp");
        Path path = dir.resolve("probe.bin");
        byte[] data = new byte[n];
        Arrays.fill(data, (byte) 7);
        Files.write(tmp, data);
        Files.move(tmp, path, StandardCopyOption.REPLACE_EXISTING);
        int read = Files.readAllBytes(path).length;
        Files.delete(path);
        return Integer.toString(read);
    }

    private static String spawn() {
        try {
            new ProcessBuilder("/bin/java-app").start().waitFor();
            return "spawned";
        } catch (IOException | InterruptedException e) {
            return "refused";
        }
    }

    private static Map<String, String> query(HttpExchange ex) {
        Map<String, String> out = new HashMap<>();
        String q = ex.getRequestURI().getRawQuery();
        if (q != null) {
            for (String kv : q.split("&")) {
                int eq = kv.indexOf('=');
                if (eq > 0) {
                    out.put(kv.substring(0, eq), kv.substring(eq + 1));
                }
            }
        }
        return out;
    }

    private interface Body {
        String get() throws Throwable;
    }

    private static void guarded(HttpExchange ex, Body body) throws IOException {
        try {
            reply(ex, 200, body.get());
        } catch (Throwable e) {
            reply(ex, 500, e + (e.getCause() == null ? "" : ": " + e.getCause()));
        }
    }

    private static void reply(HttpExchange ex, int code, String text) throws IOException {
        byte[] b = text.getBytes(StandardCharsets.UTF_8);
        ex.getRequestBody().readAllBytes();
        ex.sendResponseHeaders(code, b.length);
        try (var out = ex.getResponseBody()) {
            out.write(b);
        }
    }
}
