# Чем Ruby пользуется у системы: расширения, потоки, таймерный поток, сеть,
# файлы, сигналы, SQLite. Для трассы (tools/ruby-trace.sh) и самопроверки.
%w[openssl socket json psych bigdecimal digest etc fiddle io/console io/wait io/nonblock securerandom stringio strscan
   tempfile timeout tmpdir zlib nokogiri sqlite3 bcrypt nio puma msgpack net/http].each { |lib| require lib }

def check(what)
  raise "#{what}: #{yield.inspect}" unless yield == true
  puts "ok   #{what}"
end

check("version") { RUBY_VERSION.start_with?("3.4.") && RUBY_PLATFORM == "x86_64-linux-musl" }
check("cpus") { Etc.nprocessors >= 1 }
check("random") { SecureRandom.hex(16).size == 32 }
check("sha256") { OpenSSL::Digest::SHA256.hexdigest("") == Digest::SHA256.hexdigest("") }
check("bcrypt") { BCrypt::Password.create("secret", cost: 4) == "secret" }
check("local time") { ENV["TZ"] = "Asia/Tokyo"; Time.at(0).hour == 9 }
check("threads") { (1..8).map { |i| Thread.new { sleep 0.01; i } }.sum(&:value) == 36 }
check("timeout") { Timeout.timeout(0.05) { sleep 5 } rescue $!.is_a?(Timeout::Error) }
check("preemption") { n = 0; t = Thread.new { loop { n += 1 } }; sleep 0.3; t.kill; t.join; n > 0 }
check("condvar") { q = Queue.new; Thread.new { sleep 0.02; q << 1 }; q.pop(timeout: 5) == 1 }
check("fiber") { Fiber.new { Fiber.yield 1; 2 }.then { |f| [f.resume, f.resume] } == [1, 2] }
check("ractor") { $VERBOSE = nil; Ractor.new { 6 * 7 }.take == 42 }
check("signal") { got = nil; Signal.trap("USR1") { got = true }; Process.kill("USR1", $$); sleep 0.05; got }
check("files") { Dir.mktmpdir { |d| File.write("#{d}/a", "x"); File.rename("#{d}/a", "#{d}/b"); Dir.children(d) == ["b"] } }
check("flock") { Tempfile.create { |f| f.flock(File::LOCK_EX) == 0 } }
check("pipe") { r, w = IO.pipe; w << "x"; w.close; r.read == "x" }
check("tcp") do
  s = TCPServer.new("127.0.0.1", ENV.fetch("CHECK_PORT", 0).to_i)
  Thread.new { c = s.accept; c.write(c.readpartial(9).upcase); c.close }
  TCPSocket.open("127.0.0.1", s.addr[1]) { |c| c.write("hello"); c.read } == "HELLO"
end
check("sqlite") do
  Dir.mktmpdir do |d|
    db = SQLite3::Database.new("#{d}/t.db")
    db.execute("PRAGMA journal_mode=WAL")
    db.execute("CREATE TABLE t(a)")
    db.transaction { 100.times { |i| db.execute("INSERT INTO t VALUES (?)", [i]) } }
    db.get_first_value("SELECT sum(a) FROM t") == 4950
  end
end
check("nokogiri") { Nokogiri::HTML5("<p>hi").at("p").text == "hi" }
check("gc") { a = Array.new(200_000) { |i| i.to_s }; a = nil; GC.start; GC.compact; true }
# На Linux программу запустить можно, поэтому проверка — только в WS-OS.
if ENV["CHECK_PORT"]
  check("no processes") do
    [-> { Process.spawn("/usr/bin/ruby") }, -> { fork {} }].all? do |start|
      start.call
      false
    rescue Errno::EACCES, Errno::ENOSYS, NotImplementedError
      true
    # Так библиотеки ищут редактор и утилиты (pry): нет программы — nil.
    end && system("which", "vi").nil?
  end
end
puts "yjit #{defined?(RubyVM::YJIT) ? (RubyVM::YJIT.enable; RubyVM::YJIT.enabled?) : "not built"}"
puts "OK"
