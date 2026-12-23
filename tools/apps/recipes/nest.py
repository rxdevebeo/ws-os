"""NestJS: запись кладётся в очередь BullMQ, в базу её пишет отдельная программа."""
from _js import JsApp

MAIN = r'''
import 'reflect-metadata';
import { NestFactory } from '@nestjs/core';
import { Module, Controller, Get, Post, Body, Query, Header } from '@nestjs/common';
import { BullModule, InjectQueue, Processor, WorkerHost } from '@nestjs/bullmq';
import { Queue, Job } from 'bullmq';
import { Redis } from 'ioredis';
const db = () => import(process.env.DB_MODULE as string);
// В модулях ES BullMQ сам клиента не находит: ему нужен готовый.
const connection = new Redis({ host: process.env.REDIS_HOST, port: Number(process.env.REDIS_PORT), password: process.env.REDIS_PASSWORD, db: Number(process.env.REDIS_DB),
  maxRetriesPerRequest: null, ...(process.env.DB_CA ? { tls: { servername: process.env.REDIS_HOST, ca: require('fs').readFileSync(process.env.DB_CA) } } : {}) });
connection.on('error', (e) => console.error('redis:', e.message));
@Controller()
class Notes {
  constructor(@InjectQueue('notes') private readonly queue: Queue) {}
  @Get('/') @Header('content-type', 'text/html') async page() { return `<h1>notes: ${await (await db()).count()}</h1>`; }
  @Get('/api/notes') async find(@Query('title') title: string) { return (await db()).find(title); }
  @Post('/api/notes') async add(@Body() body: { title: string }) {
    const added = this.queue.add('note', { title: body.title }, { attempts: 60, backoff: { type: 'fixed', delay: 1000 }, removeOnComplete: true });
    const late = new Promise((_, no) => setTimeout(() => no(new Error('queue')), 5000));
    await Promise.race([added, late]);
    return { title: body.title };
  }
}
@Processor('notes', { concurrency: 4 })
class Worker extends WorkerHost { async process(job: Job) { return (await db()).add(job.data.title); } }
const queue = [BullModule.forRoot({ connection }), BullModule.registerQueue({ name: 'notes' })];
@Module({ imports: queue, controllers: [Notes] }) class Web {}
@Module({ imports: queue, providers: [Worker] }) class Work {}
async function start() {
  if (process.env.ROLE === 'worker') { const app = await NestFactory.createApplicationContext(Work); app.enableShutdownHooks(); }
  else { const app = await NestFactory.create(Web); app.enableShutdownHooks(); await app.listen(Number(process.env.PORT), '127.0.0.1'); }
}
start();
'''


class Recipe(JsApp):
    services = ("pg", "valkey")
    variants = ("p",)
    deps = {"@nestjs/core": "12.7.6", "@nestjs/common": "12.7.6", "@nestjs/platform-express": "12.7.6", "@nestjs/bullmq": "12.1.0", "bullmq": "6.9.0", "ioredis": "6.2.0", "reflect-metadata": "0.2.2", "rxjs": "7.8.2"}
    dev = {"typescript": "5.9.3", "@types/node": "24.10.1"}
    scripts = {"build": "tsc -p ."}
    files = {"src/main.mts": MAIN.replace("require('fs')", "(await import('node:fs'))"),
             "tsconfig.json": '{"compilerOptions": {"target": "es2023", "module": "nodenext", "moduleResolution": "nodenext", "outDir": "dist", "experimentalDecorators": true, "emitDecoratorMetadata": true, "strict": false, "skipLibCheck": true}, "include": ["src"]}'}
    command = ("/bin/node", "{HERE}/dist/main.mjs")
    wait = 30

    def env(self, v):
        t = self.target
        return super().env(v) | {"REDIS_HOST": t.host, "REDIS_PORT": str(t.port("valkey")), "REDIS_PASSWORD": self.pw, "REDIS_DB": str(self.db)}

    def programs(self, v):
        p = super().programs(v)
        return p | {"worker": dict(p[""], env=p[""]["env"] | {"ROLE": "worker"}, data=None)}
