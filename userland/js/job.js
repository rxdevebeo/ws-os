// Разовое задание манифеста для проверки (tools/test-manifest.sh):
//   bun /app/job.js ИМЯ КОД — пишет строку и завершается с кодом КОД.
const [name = "job", code = "0"] = process.argv.slice(2);
console.log(`job ${name} ran, exit ${code}`);
process.exit(Number(code));
