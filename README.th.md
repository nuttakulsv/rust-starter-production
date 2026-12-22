# rust-starter-production

[English](README.md) | ภาษาไทย

Rust backend starter (axum + SQLx) ที่ clone มาแล้วรันได้ทันที และใช้ **binary เดียวกัน deploy ได้ทั้งแบบ monolith และแบบแยกเป็น 2 service** มีเพดานกำกับทุกทรัพยากรที่ใช้ มี test สำหรับจุดที่เกิด race แล้วกระทบผู้ใช้ และติดตามการทำงานได้ตั้งแต่ request แรก

[![CI](https://github.com/nuttakulsv/rust-starter-production/actions/workflows/ci.yml/badge.svg)](https://github.com/nuttakulsv/rust-starter-production/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
![Rust](https://img.shields.io/badge/Rust-1.94%2B-000000?logo=rust&logoColor=white)
![PostgreSQL](https://img.shields.io/badge/PostgreSQL-17-4169E1?logo=postgresql&logoColor=white)

```console
$ git clone https://github.com/nuttakulsv/rust-starter-production.git
$ cd rust-starter-production
$ cargo run --bin dev
{"level":"INFO","message":"Listening","public":"0.0.0.0:8080","management":"127.0.0.1:8081","target":"all"}
```

ไม่ต้องใช้ Docker ไม่ต้องรัน `createdb` ไม่ต้อง copy ไฟล์ `.env` และไม่ต้องสร้าง key เอง `tools/dev` เปิด PostgreSQL 17 จริงจาก binary ที่ระบุเวอร์ชันไว้ ([zonky embedded-postgres](https://github.com/zonkyio/embedded-postgres) ดาวน์โหลดจาก Maven Central ครั้งเดียวแล้วตรวจ checksum กับ `tools/pg17.sha256`) เก็บข้อมูลไว้ที่ `./.data/postgres` สร้าง signing key ที่ `./.data/dev-key.pem` แล้วรันแอป ส่วน `starter` ซึ่งเป็น binary สำหรับ production ไม่มีเครื่องมือเหล่านี้รวมอยู่ด้วย ดูได้จาก `cargo tree -p rust-starter-production -e normal` ที่ไม่มี `localpg` ต้องใช้ Rust 1.94 ขึ้นไป พร้อม `curl`, `unzip` และ `tar` สำหรับดาวน์โหลด PostgreSQL ครั้งแรกบน macOS และ Linux

ถ้าจะนำไปใช้เริ่มต้น service ใหม่ ให้กด **Use this template** บน GitHub หรือ clone แล้วลบ `.git` ออก

โปรเจกต์นี้เป็น starter ฝั่ง Rust ที่มาคู่กับ [go-starter-production](https://github.com/nuttakulsv/go-starter-production), [springboot-starter-production](https://github.com/nuttakulsv/springboot-starter-production) และ [nestjs-starter-production](https://github.com/nuttakulsv/nestjs-starter-production) ทุกตัวใช้ endpoint, request body, response body และ `errorCode` เหมือนกัน frontend ที่เขียนให้ตัวหนึ่งจึงใช้กับตัวอื่นได้เลย (log ใน README นี้ตัดทอนให้สั้นลง)

## starter นี้ให้อะไรบ้าง

| | |
|---|---|
| **Auth** | สมัครสมาชิก, login, refresh, logout และเปลี่ยนรหัสผ่าน ใช้ Ed25519 (EdDSA) ลงลายเซ็น access token และเผยแพร่ public key ผ่าน JWKS ส่วน refresh token เป็นแบบ opaque เก็บในรูป SHA-256 digest และ rotate ทุกครั้งที่ใช้ ถ้าพบการใช้ซ้ำ ระบบจะ revoke ทุก session จากการ login ครั้งนั้น เมื่อเปลี่ยนรหัสผ่าน ระบบจะ sign out ทุกเครื่องพร้อมกัน |
| **Deploy ได้ 2 แบบ** | `--target all` รันทุกอย่างใน process เดียว ส่วน `--target api` + `--target identity` แยกงานเป็น 2 service โดย identity ดูแลรหัสผ่าน, refresh token และ signing key บน private network ส่วน api ตรวจ token เองจาก JWKS ใน cache และจัดการ endpoint ที่เหลือ ทั้ง 2 แบบใช้ binary, test และ API ชุดเดียวกัน |
| **จำกัดการใช้ทรัพยากร** | จำกัดจำนวน request ที่รับพร้อมกัน มีคิวแยกสำหรับ Argon2id (แต่ละ hash ใช้ 19 MiB และรันนอก async runtime) กำหนดขนาด PostgreSQL pool, rate limit ต่อ IP, ขนาด body, จำนวน connection และกำหนดเวลาสำหรับ socket เมื่อเกินเพดาน service จะตอบ `503` + `Retry-After` ทันที เพื่อให้ request อื่นทำงานต่อได้โดยไม่ช้าลง |
| **Error** | ทุก error ใช้รูปแบบตาม [RFC 9457](https://www.rfc-editor.org/rfc/rfc9457) พร้อม `errorCode` ที่คงที่และ request ID รวมถึง 404/405 จาก router, request ที่ extractor ปฏิเสธ และ panic |
| **Observability** | JSON log มี request ID และ trace ID ติดตาม trace ข้ามจาก api → identity ได้ด้วย OpenTelemetry และอ่าน Prometheus metrics ได้ผ่าน management port ที่แยกออกมา |
| **การทดสอบ** | มี unit test 38 เคส และชุด end-to-end test ที่เปิด process จริงบน port จริงกับ PostgreSQL จริง รันทั้งกับ monolith **และ** กับ api + identity ที่แยก process กัน |
| **Build และ deploy** | ใช้ distroless image ที่รันแบบ non-root มี CI บน Rust เวอร์ชันต่ำสุดที่รองรับ (1.94) และ stable ใช้ clippy กับ `-D warnings`, cargo-deny สำหรับตรวจ license และ advisory และใช้ Dependabot |

ไม่มี ORM, macro ที่ต้องต่อฐานข้อมูลตอน build หรือ dependency injection container ส่วน dependency หลักคือ axum, hyper, SQLx, jwt-compact ที่ใช้ ed25519-dalek, argon2, reqwest, Prometheus client และ OpenTelemetry

## ลองใช้ auth ผ่าน terminal

```console
$ curl -s -X POST localhost:8080/v1/auth/register -H 'Content-Type: application/json' \
    -d '{"email":"somchai@example.com","password":"correct-horse-battery","name":"สมชาย ใจดี"}'
{"tokenType":"Bearer","accessToken":"eyJhbGciOiJFZERTQSIsImtp…","expiresIn":900,"refreshToken":"…"}

$ curl -s localhost:8080/v1/users/me -H "Authorization: Bearer $ACCESS"
{"id":"13229586-e8fe-4c9c-8d50-1790f4c70105","email":"somchai@example.com","name":"สมชาย ใจดี","role":"user","createdAt":"2026-12-21T23:33:10.526823Z"}

$ curl -s -X POST localhost:8080/v1/auth/refresh -H 'Content-Type: application/json' -d "{\"refreshToken\":\"$REFRESH\"}"
{"tokenType":"Bearer","accessToken":"…","expiresIn":900,"refreshToken":"…"}

# The same refresh token again, as a thief replaying a stolen copy would:
$ curl -s -X POST localhost:8080/v1/auth/refresh -H 'Content-Type: application/json' -d "{\"refreshToken\":\"$REFRESH\"}"
{"type":"about:blank","title":"Unauthorized","status":401,"detail":"Refresh token was already used. All sessions from this sign-in have been revoked.","instance":"/v1/auth/refresh","errorCode":"AUTH_REFRESH_REUSED","requestId":"6d880f35d80a5481b2f8bd995403b0d5"}

$ curl -s localhost:8081/actuator/prometheus | grep ^auth_
auth_login_failures_total 0
auth_refresh_reuse_total 1
```

การส่ง refresh token เดิมซ้ำทำให้ระบบ revoke token ที่เพิ่งออกให้ตอน refresh ครั้งแรกด้วย คนที่ถือ token ใหม่นั้นจึงถูก sign out เช่นกัน ควรตั้ง alert เมื่อ `auth_refresh_reuse_total` เพิ่มขึ้น เพราะหมายถึงมีคนขโมย refresh token หรือ client มี bug

| Method | Path | Auth | |
|---|---|---|---|
| `POST` | `/v1/auth/register` | — | `201` ได้ token 1 คู่ |
| `POST` | `/v1/auth/login` | — | `200` ได้ token 1 คู่ |
| `POST` | `/v1/auth/refresh` | — | `200` ได้ token คู่ใหม่ ส่วน refresh token เดิมใช้ไปแล้ว |
| `POST` | `/v1/auth/logout` | — | `204` ปิด session จากการ login ครั้งนั้น |
| `GET` | `/v1/users/me` | Bearer | ข้อมูลของ user ที่ login อยู่ |
| `PATCH` | `/v1/users/me` | Bearer | เปลี่ยน `name` |
| `POST` | `/v1/users/me/password` | Bearer | ได้ token คู่ใหม่ ปิด session อื่นทั้งหมด |
| `GET` | `/v1/users?page=&limit=` | Bearer, admin | รายชื่อ user แบบแบ่งหน้า |
| `GET` | `/health/live`, `/health/ready` | — | ตรวจสถานะด้วย health probe |
| `GET` | `/docs`, `/docs/json` | — | Swagger UI และ OpenAPI (ปิดใน `prod` เว้นแต่จะตั้ง `SWAGGER_ENABLED=true`) |
| `GET` | `/.well-known/jwks.json` | — | public key สำหรับตรวจลายเซ็น |

## binary เดียว รันได้ทั้งแบบ monolith และ microservices

```text
                         --target all (default)
  client ──► :8080  [ admission · CORS · body limit · rate limit · bearer · users · identity ] ──► PostgreSQL

                         --target api + --target identity
  client ──► :8080  api [ admission · CORS · body limit · rate limit · bearer (cached JWKS) · users ]
                         │  private HTTP: INTERNAL_TOKEN, traceparent, request id, no retries
                         ▼
             :8090  identity [ register · login · refresh · logout · password · JWKS ]  (private network)
                         both ──► PostgreSQL (api with a role that cannot read password hashes)
```

ลองรันแบบแยก service บนเครื่องด้วย `cargo run --bin dev -- --split` (api ใช้ port 8080, identity ใช้ port 8090 และทั้งคู่ใช้ embedded database ตัวเดียวกัน)

เมื่อแยก service แล้ว แต่ละส่วนทำงานดังนี้

- **เพิ่ม replica เฉพาะส่วนที่ใช้ทรัพยากรเยอะได้** ตอน login และสมัครสมาชิก เวลาส่วนใหญ่หมดไปกับ Argon2id ส่วนการอ่าน profile แทบไม่เสียเวลากับ Argon2id เลย จึงรัน identity 2 replica กับ api 10 replica หรือสลับกันก็ได้
- **จำกัดความเสียหายได้ในวงแคบลง** มีเฉพาะ identity ที่ถือ private key และอ่าน password hash ได้ `deploy/roles.sql` กำหนด PostgreSQL role ให้ api มีสิทธิ์ `SELECT` เพียง 6 คอลัมน์ของ `users` และ `UPDATE` เพียง 2 คอลัมน์ ชุด end-to-end test ก็รัน api ด้วย role นี้
- **ยังอ่านข้อมูลได้เมื่อ identity หยุดทำงานชั่วคราว** api ตรวจ access token เองด้วย key จาก JWKS ของ identity (เก็บใน cache 5 นาที ใช้ต่อได้ถึง 15 นาที และดึงเพียงครั้งเดียวไม่ว่าจะมี request ที่หา key ใน cache ไม่เจอพร้อมกันกี่ตัว) ระหว่างที่ identity restart ยังเรียก `/v1/users/me` ได้ ส่วนการ login จะได้ `503` จนกว่า identity จะกลับมา
- **ข้อมูลยังสอดคล้องกันเหมือนเดิม** การสมัครสมาชิกและสร้าง session แรกยังอยู่ใน transaction เดียวกัน ส่วนการ refresh, จัดการ token ที่ถูกใช้ซ้ำ, logout และเปลี่ยนรหัสผ่านยังต้องรอ PostgreSQL lock ตัวเดียวกันของ user คนนั้น เมื่อแยก service แล้วก็ไม่มี transaction ไหนต้องคร่อมการเรียก HTTP และ api จะไม่ retry เมื่อเรียก identity ดังนั้นแม้ response จะหายระหว่างทาง ก็ไม่มีการใช้ refresh token ซ้ำเพราะ retry
- **identity ตรวจสิทธิ์แม้จะเรียกจาก private network** ทุก request ภายในต้องส่ง `INTERNAL_TOKEN` ระบบใช้ path หลัง decode และจัดรูปแบบแล้ว และเปรียบเทียบ token แบบ constant time ก่อนอ่าน body สำหรับ route เปลี่ยนรหัสผ่าน ระบบจะตรวจ access token ของ user ด้วย แล้วอ่าน user ID จาก token นั้น บน production ให้ใช้ mTLS หน้า identity ด้วย

## รับโหลดสูงโดยยังตอบได้เร็ว

แต่ละ limit ดูแลทรัพยากรคนละส่วน ช่วยให้ระบบตอบได้เร็วเมื่อเกินเพดาน และติดตามได้จาก metrics

| สิ่งที่จำกัด | ค่าเริ่มต้น | เมื่อเกิน limit |
|---|---|---|
| จำนวน request ที่ประมวลผลงานของแอปพร้อมกันต่อ process (`MAX_IN_FLIGHT`) | 64 | ตอบ `503 SERVICE_UNAVAILABLE` พร้อม `Retry-After: 1` ก่อนเขียน log, เริ่ม trace หรือตรวจอย่างอื่น ส่วน health, JWKS และ metrics ยังตอบได้ |
| จำนวน Argon2id hash ที่รันพร้อมกัน (`HASH_CONCURRENCY`) | min(2, CPUs) และมีคิวให้รออีก 2 เท่าของจำนวนนี้ | รอไม่เกิน 100 ms แล้วตอบ `503` งาน hash รันบน blocking pool จึงไม่ทำให้ async worker ค้าง เมื่อเริ่ม hash แล้วจะถือ slot ไว้จนเสร็จแม้ client จะตัดการเชื่อมต่อไปแล้ว |
| จำนวน PostgreSQL connection ต่อ process (`DATABASE_POOL_MAX`) | 10 | รอไม่เกิน 2 s ระบบจะ hash รหัสผ่าน**ก่อน**เริ่ม transaction จึงไม่มี connection ถูกจองทิ้งไว้ระหว่างคำนวณ hash ที่ใช้หน่วยความจำ 19 MiB |
| จำนวน request ต่อ IP ต่อนาที (`RATE_LIMIT_MAX`, `AUTH_RATE_LIMIT_MAX`) | 100 และ 10 สำหรับ auth | ตอบ `429` พร้อมจำนวนวินาทีที่เหลือก่อนขึ้นนาทีถัดไป แบ่ง lock เป็น 64 shard และนับ IPv6 เป็นกลุ่มละ /64 ระบบตรวจ route ของ auth หลัง percent-decode path แล้ว จึงยังนับ `/v1/%61uth/login` เป็น auth request ถ้ามี client เกิน 262,144 รายใน 1 นาที จะนับ client ที่มาใหม่เป็นกลุ่มละ /24 หรือ /48 ทำให้ IP ใหม่จำนวนมากจากเครือข่ายเดียวกันใช้โควตาร่วมกัน โดยเครือข่ายอื่นยังมีโควตาของตัวเอง |
| ขนาด request body (`BODY_LIMIT`) | 100 KB | ตอบ `413` ก่อนอ่าน body ถ้า `Content-Length` ระบุว่าขนาดเกิน ถ้ารู้ขนาดไม่ได้ล่วงหน้าจะตอบทันทีที่อ่านเกิน limit |
| Connection และ client ที่รับส่งข้อมูลช้า | 8,192 public connections, header 5 s, body 15 s, write 20 s, idle 60 s, ขนาด header 32 KiB | เมื่อใช้ slot ครบจะพักการรับ connection ใหม่ และปิด connection ที่ค้าง ถ้า accept ไม่สำเร็จจะข้ามเฉพาะ connection นั้น ถ้า file descriptor หมดจะพักเฉพาะ listener ที่เจอปัญหา |

เมื่อได้รับ `SIGTERM` ตัว process จะทำให้ readiness probe ไม่ผ่าน รอ `SHUTDOWN_PROPAGATION_DELAY` เพื่อให้ load balancer เห็นสถานะใหม่ แล้วรอให้ request ที่รับไว้ทำงานเสร็จ (ไม่เกิน 30 s) จากนั้นจึงปิด pool และส่ง trace ที่ค้างอยู่ มี test ที่ให้คำสั่งเขียนข้อมูลรอ row lock ค้างไว้ขณะส่ง `SIGTERM` แล้วตรวจว่าคำสั่งนั้น commit สำเร็จ

## ทดสอบแบบที่ระบบจะเจอเมื่อถูกโจมตี

test หลักเปิด server จริงบน port จริงกับ PostgreSQL จริง ส่ง request เข้ามาพร้อมกัน แล้วตรวจผลในฐานข้อมูล test ของ public endpoint ทุกกลุ่มรัน 2 ครั้ง ครั้งแรกกับ monolith และอีกครั้งกับ api 2 process ที่เรียก identity 2 process โดยทุก process ใช้ฐานข้อมูลเดียวกัน

| Race | จำนวนรอบ | เมื่อไม่มี lock แยกต่อ user | เมื่อมี lock |
|---|---|---|---|
| ใช้ refresh token ที่ขโมยมาซ้ำขณะที่เจ้าของกำลัง refresh | 15 | ยังมี token ที่ใช้ได้หลัง revoke ใน 7 รอบ | 0 |
| logout ขณะที่อีก request กำลัง refresh ด้วย token เดียวกัน | 15 | ยังมี token ที่ใช้ได้หลัง logout ใน 6 รอบ | 0 |
| เปลี่ยนรหัสผ่านขณะที่ client ส่ง request เพื่อ refresh ต่อเนื่อง | 15 | session ที่สร้างก่อนเปลี่ยนรหัสผ่านยังใช้ได้ใน 13 รอบ | 0 |
| refresh ด้วย token เดียวกันพร้อมกัน 12 ครั้ง | 1 | สำเร็จเพียง 1 ครั้ง | สำเร็จเพียง 1 ครั้ง |
| สมัครสมาชิกด้วย email เดียวกันพร้อมกัน 12 ครั้ง | 1 | ได้ `201` 1 ครั้ง และ `409` 11 ครั้ง | ได้ `201` 1 ครั้ง และ `409` 11 ครั้ง |

ตัวเลขในคอลัมน์ “เมื่อไม่มี lock” มาจากการแก้ `lock_user` ให้ไม่ทำอะไร แล้วรัน `cargo test --test e2e -- --group races` เพราะ race test ที่ผ่านเหมือนกันไม่ว่าจะมี lock หรือไม่ ย่อมบอกไม่ได้ว่า lock ช่วยป้องกัน race ได้จริง (2 แถวสุดท้ายตั้งใจให้ผ่านแม้ไม่มี lock เพราะมี `UPDATE` แบบมีเงื่อนไขและ unique index ดูแลอยู่แล้ว) ตอนเขียน starter นี้ วิธีตรวจแบบเดียวกันช่วยให้เจอ bug ในตัว test เอง 2 จุด คือ test ของ logout race ที่ไม่เคยเปิดโอกาสให้การ rotate token เสร็จก่อน และ test การรับ request ที่เกิด race กับขั้นตอนคืนทรัพยากรของ server เอง

เคสอื่นที่ทดสอบมีทั้ง token ที่ถูกแก้ไข, ไม่มีลายเซ็น, หมดอายุ หรือลงลายเซ็นผิด key, การส่ง refresh token แทน access token, การใช้ access token ที่ออกก่อนเปลี่ยนรหัสผ่าน, การพยายามกำหนด `role` และ `id` ผ่าน mass assignment, JSON ที่ซ้อนกันหลายชั้น, input ที่หน้าตาเหมือน SQL และการตรวจว่า email ที่ไม่มีในระบบกับรหัสผ่านที่ผิดได้คำตอบเหมือนกัน นอกจากนี้ยังทดสอบการส่ง 100 request พร้อมกันจาก IP เดียวเมื่อตั้ง rate limit ไว้ที่ 40 (ผ่าน 40 request พอดี), การส่ง body ค้างไว้จนช่องรับ request เต็มแล้วตรวจว่าระบบรับงานได้อีกเมื่อ client ตัดการเชื่อมต่อ, การดึง JWKS ครั้งเดียวเมื่อมี 100 request เข้ามาขณะที่ cache ว่าง, การใช้ key ใน cache ระหว่างที่ identity หยุดทำงาน, response จากการ refresh ที่หายระหว่างทาง, สิทธิ์ของ role ที่จำกัดไว้สำหรับ api, การส่ง trace context ข้าม private HTTP และการตรวจว่า access log ไม่มีรหัสผ่านหรือ token

## ผล benchmark

`make bench` จะ build release binary เปิดแอปพร้อม embedded PostgreSQL แล้วส่งโหลดด้วย `tools/bench` (ใช้ virtual user 64 ราย แต่ละรายมีบัญชีของตัวเอง เริ่มด้วยการ warm-up แล้วทดสอบสถานการณ์ละ 3 รอบ รอบละ 20 s) ตัวเลขด้านล่างมาจากการกดรัน workflow **Benchmark** 3 ครั้งบน runner ฟรีของ GitHub (server, PostgreSQL และตัวสร้างโหลดใช้ 2 vCPUs ร่วมกัน) runner แต่ละเครื่องให้ผลต่างกัน สำหรับ route ที่ใช้ทรัพยากรน้อยที่สุด ครั้งที่เร็วที่สุดทำได้ 1.9 เท่าของครั้งที่ช้าที่สุด จึงควรเทียบตัวเลขภายในการรันครั้งเดียวกัน บน server จริงคาดว่าจะรองรับได้มากกว่านี้หลายเท่า

| สถานการณ์ | req/s ที่สำเร็จ (มัธยฐานของ 3 รอบ จากการรันครั้งที่ช้าที่สุดถึงเร็วที่สุด) | latency ที่ p99 | งานที่ทำต่อ request |
|---|---|---|---|
| `GET /health/live` | 34,800 – 65,700 | 2.1 – 3.8 ms | ผ่าน middleware ครบทุกชั้น โดยไม่เรียกฐานข้อมูล |
| `GET /v1/users/me` | 4,700 – 8,200 | 11 – 19 ms | ตรวจ token, ตรวจ `token_version` และอ่านแถวของ user รวมเป็นการอ่านด้วย primary key 2 ครั้ง |
| `POST /v1/auth/refresh` | 1,100 – 1,700 | 66 – 118 ms | เปิด transaction ที่ใช้ lock แยกต่อ user รัน SQL 7 คำสั่ง และสร้างลายเซ็น Ed25519 ใหม่ |
| `POST /v1/auth/login` | 26 – 54 | 180 – 250 ms | รัน Argon2id พร้อมกันครั้งละ 2 งานบน 2 CPUs ส่วน virtual user อีก 63 รายได้ `503` กลับมาอย่างรวดเร็ว |

**เมื่อโหลดเกินกำลัง** ในการรันแต่ละครั้ง ขั้นต่อมาจะส่ง request ไปที่ `/v1/users/me` ด้วยอัตรา 2 เท่าของที่เพิ่งวัดได้ โดยใช้ open model (ส่ง request ใหม่โดยไม่รอคำตอบของ request ก่อนหน้า) service ยังประมวลผลได้ 75–84% ของกำลังที่วัดได้ โดย p99 ต่ำกว่า 30 ms ส่วน request ที่เหลือได้ `503` ในเวลาประมาณ 1–2 ms ที่ค่ามัธยฐาน หน่วยความจำของ server อยู่ที่ 115–136 MiB ระบบตั้งใจปฏิเสธ request ก่อนเขียน log, เริ่ม trace และเก็บ metrics เพื่อให้ request ที่ถูกปฏิเสธใช้ทรัพยากรน้อยมาก

ลองรันเองด้วย `make bench` หรือ `sh bench/run.sh -duration 10s -c 32 -overload 2` ถ้าต้องการใช้ PostgreSQL ของตัวเองให้กำหนด `DATABASE_URL` ทุก request จะเขียน access log 1 บรรทัดลง `.data/bench/server.log` เหมือนบน production เมื่อรันครบทั้งชุด ไฟล์นี้จะมีขนาดเกิน 1 GB

## การติดตามการทำงานของระบบ (Observability)

- **Log** แต่ละ request เขียน JSON 1 บรรทัด มี `requestId`, `traceId`, `spanId`, target, รูปแบบ route (ไม่ใส่ ID จริงจาก path), status, ระยะเวลา และจำนวน byte ไม่มี body, token, cookie หรือ query string ส่วน request ที่ถูกปฏิเสธตั้งแต่ขั้นรับเข้า ระบบจะนับจำนวนโดยไม่เขียน log
- **Trace** ใช้ OpenTelemetry กับ W3C trace context และส่งออกผ่าน OTLP/HTTP เมื่อกำหนด `OTEL_EXPORTER_OTLP_ENDPOINT` แล้ว request ที่ผ่านทั้ง api และ identity จะอยู่ใน trace เดียวกัน response header `X-Request-Id` มีค่าเท่ากับ trace ID จึงใช้ ID จากรายงาน bug ของ user เปิดดู trace ได้ทันที
- **Metrics** อ่านได้จาก `/actuator/prometheus` บน `MANAGEMENT_PORT` (8081) มี `http_server_requests_seconds` แยกตาม method, route และ status, ตัวนับ `auth_login_failures_total` และ `auth_refresh_reuse_total`, gauge ของ `sqlx_pool_connections_*`, การรับ request, คิว hash และ rate limit บน Linux ยังมี CPU, หน่วยความจำ และ file descriptor (`process_*`) ห้ามเปิด management port ให้เข้าถึงจากอินเทอร์เน็ต

## โครงสร้างโปรเจกต์

```text
src/bin/starter.rs  production entry point (--target all | api | identity)
src/app/            config, wiring per target, listeners and connection slots, readiness, graceful drain
src/httpx/          problems, request id, JSON + validation, CORS, body limit, rate limit, admission
src/identity/       register, login, refresh, logout, password, admin seed, Argon2id gate, private HTTP + client
src/users/          /me, rename, admin list
src/token/          Ed25519 issuer, verifier, bearer layer, JWKS and the remote key cache
src/postgres/       pool, embedded checksummed migrations
src/observe/        JSON logs, OpenTelemetry, Prometheus
tools/localpg/      embedded PostgreSQL for dev and tests only
tools/dev/          embedded PostgreSQL + dev key, then the app (--split for two services)
tools/bench/        load driver used by bench/run.sh
tests/              black-box end-to-end suite, both deployment shapes
deploy/             roles.sql for the restricted api role, prometheus.yml
scripts/smoke.sh    end-to-end check of a running deployment
```

แต่ละ feature module ดูแล route และ SQL ของตัวเอง ถ้าจะเพิ่ม feature ให้ใช้ `src/users` เป็นต้นแบบ โดยเก็บ query ไว้ใน `store.rs` เขียน route ใน `mod.rs` แล้วลงทะเบียนใน `src/app/mod.rs`

## การตั้งค่า

ทุกค่ากำหนดผ่าน environment variable ถ้ามีไฟล์ `.env` ใน working directory แอปจะอ่านไฟล์ก่อน โดยค่าใน environment จริงมีผลเหนือกว่า ตอน start แอปจะรายงานปัญหาการตั้งค่าทั้งหมดพร้อมกันโดยไม่แสดงค่าของ secret

| ตัวแปร | ค่าเริ่มต้น | |
|---|---|---|
| `APP_ENV` | `dev` | `prod` ปิด Swagger และเก็บตัวอย่าง 10% ของ trace |
| `TARGET` (หรือ `--target`) | `all` | `all`, `api` หรือ `identity` |
| `PORT`, `MANAGEMENT_PORT` | `8080`, `8081` | |
| `BIND_ADDRESS`, `MANAGEMENT_BIND_ADDRESS` | `0.0.0.0` ส่วน management ใช้ `127.0.0.1` ใน dev | |
| `DATABASE_URL` | — | `postgres://…` (ใช้ URL แบบ `jdbc:postgresql://…` ได้ด้วย) ใช้ร่วมกับ `DATABASE_USERNAME`, `DATABASE_PASSWORD` |
| `DATABASE_POOL_MAX` | `10` | ต่อ process |
| `JWT_PRIVATE_KEY_FILE` | — | Ed25519 key ในรูป PKCS#8 PEM ใช้เฉพาะ `all` และ `identity` สร้างด้วย `openssl genpkey -algorithm ed25519 -out jwt.pem` |
| `JWT_PUBLIC_KEYS_FILE` | — | public key เพิ่มเติม (JWK set) ที่ยังให้ใช้ตรวจ token ได้ระหว่างเปลี่ยน key |
| `IDENTITY_URL` | — | ใช้เฉพาะ `api` เช่น `http://identity:8090` |
| `INTERNAL_TOKEN` | — | ใช้กับ `api` และ `identity` ต้องยาวอย่างน้อย 32 ตัวอักษรและตรงกันทั้ง 2 ฝั่ง |
| `ACCESS_TOKEN_TTL`, `REFRESH_TOKEN_TTL` | `15m`, `30d` | |
| `RATE_LIMIT_MAX`, `AUTH_RATE_LIMIT_MAX` | `100`, `10` | ต่อ IP ต่อนาที |
| `TRUST_PROXY`, `TRUSTED_PROXIES` | `none`, ช่วง IP ของ private network | `native` อ่าน `X-Forwarded-For` เฉพาะเมื่อ request ผ่าน proxy ที่ระบุไว้ |
| `BODY_LIMIT` | `100KB` | |
| `MAX_IN_FLIGHT`, `HASH_CONCURRENCY` | `64`, min(2, CPUs) | |
| `CORS_ORIGINS` | — | คั่นด้วย comma ใช้ `https://*.example.com` ได้ |
| `ADMIN_EMAIL`, `ADMIN_PASSWORD` | — | สร้าง admin ตอน start แอป ถ้ามี user อยู่แล้วจะเปลี่ยน role เป็น admin เฉพาะเมื่อรหัสผ่านตรงกัน |
| `SWAGGER_ENABLED` | เปิดใน dev ปิดใน prod | |
| `LOG_LEVEL`, `LOGGING_LEVEL_HTTP` | `INFO` | `LOGGING_LEVEL_HTTP=WARN` ปิดการเขียน access log |
| `OTEL_EXPORTER_OTLP_ENDPOINT`, `OTEL_SERVICE_NAME` | —, `rust-starter-production` | เช่น `http://jaeger:4318` |
| `MANAGEMENT_TRACING_ENABLED`, `MANAGEMENT_TRACING_SAMPLING_PROBABILITY` | `true` สำหรับค่าตัวแรก ส่วนตัวที่สองเป็น `1.0` และเป็น `0.1` ใน prod | |
| `SHUTDOWN_PROPAGATION_DELAY` | `1s` | |

ดูตัวแปรทั้งหมดพร้อมค่าเริ่มต้นได้ใน `.env.example`

## คำสั่ง

| | |
|---|---|
| `make dev` · `cargo run --bin dev` | รัน monolith พร้อม embedded database |
| `make dev-split` · `cargo run --bin dev -- --split` | รัน identity บน port 8090 และ api บน port 8080 |
| `make test` · `cargo test --workspace` | รัน test ทั้งหมด ชุด end-to-end test ใช้เวลาประมาณ 2.5 min บนแล็ปท็อป |
| `cargo test --test e2e -- --group races` | รันเฉพาะ test ที่ส่ง request พร้อมกัน (ใช้ `--topology all` หรือ `split` ถ้าจะทดสอบรูปแบบใดรูปแบบหนึ่ง) |
| `make lint` | รัน `cargo fmt --check` และ clippy กับ `-D warnings` |
| `make deny` | ตรวจ license, advisory และ crate ที่ซ้ำกัน (`cargo install cargo-deny`) |
| `make ci` | รันชุดเดียวกับ CI ได้แก่ test, lint และ deny |
| `make bench` | รัน load test ด้านล่างกับ release binary |
| `cargo build --release --bin starter` | build binary สำหรับ production (ประมาณ 10 MB) |

## รันด้วย Docker

```console
$ make key                                    # .data/jwt.pem, the signing key
$ docker compose --profile monolith up --build
$ make up-split                               # or: api on :8080, identity with no published port
```

image เป็นแบบ distroless (ไม่มี shell หรือ package manager) รันด้วย uid 65532 และมี binary ของแอปกับ glibc ส่วน TLS ใช้ rustls จึงไม่มี OpenSSL เมื่อใช้ profile `split` ตัว identity จะอยู่บน internal network เท่านั้น หลังจาก identity รัน migration แล้ว container `db-roles` จะรัน `deploy/roles.sql` ครั้งเดียว ส่วน api จะต่อฐานข้อมูลด้วย role `starter_api` ที่จำกัดสิทธิ์ไว้ ถ้าต้องการเปิด Prometheus ที่ `127.0.0.1:9090` และ Jaeger ที่ `127.0.0.1:16686` ให้เพิ่ม `--profile observability` พร้อมกำหนด `OTEL_EXPORTER_OTLP_ENDPOINT=http://jaeger:4318` ใน CI จะเปิดทั้ง 2 รูปแบบด้วยวิธีนี้แล้วรัน `scripts/smoke.sh` กับแต่ละแบบ โดยทดสอบสมัครสมาชิก เรียก `/me` ทำ refresh แล้วส่ง token เดิมซ้ำ ซึ่งต้องได้ `AUTH_REFRESH_REUSED` และทำให้ token ที่ออกต่อจากตัวเดิมถูก revoke จากนั้นตรวจว่า Prometheus รายงาน `auth_refresh_reuse_total` และ Jaeger แสดงรายชื่อ service

## ข้อจำกัดและคำถามที่พบบ่อย

**ทำไมไม่ใช้ ORM หรือ macro `query!` ของ SQLx?** ส่วนสำคัญของโค้ดนี้อยู่ที่คำสั่ง SQL อย่าง `pg_advisory_xact_lock`, `INSERT … ON CONFLICT DO NOTHING` และ `UPDATE … WHERE revoked_at IS NULL` ถ้าใช้ ORM คำสั่งเหล่านี้จะถูกซ่อนไว้หรือต้องเขียนโค้ดอ้อม ORM ส่วน macro ที่ตรวจ query ตอน compile ต้องมีฐานข้อมูลรันอยู่หรือมี query cache ที่ commit ไว้ทุกครั้งที่ build รวมถึงใน CI และ Docker การใช้ query ที่รันตอน runtime ทำให้ `cargo build` ใช้ได้ทุกที่ และชุด end-to-end test ก็รันทุก query กับ PostgreSQL จริง แต่ละ feature เก็บ query ของตัวเองไว้ใน `store.rs` ไฟล์เดียว

**ทำไมเลือก Ed25519 แทนการแชร์ HS256 secret?** ถ้าแชร์ secret ทุก service ที่ตรวจ token ได้ก็ปลอม token ได้ด้วย เมื่อใช้ Ed25519 มีเฉพาะ identity ที่ถือ private key ส่วน api และ service ที่เพิ่มทีหลังใช้แค่ public JWKS การลงลายเซ็นและการตรวจลายเซ็นก็ทำได้เร็ว และ token มีขนาดเล็ก

**ใช้แทน starter ฝั่ง Go, Spring หรือ NestJS ได้ไหม?** ไฟล์ migration ที่ใช้สร้าง schema ตรงกับของ Go starter ทุก byte ส่วน password hash ใช้รูปแบบ Argon2id PHC และ parameter ชุดเดียวกัน (มี test ตรวจ hash ที่สร้างจาก Spring starter) จึงย้ายแถวใน `users` และ `refresh_tokens` มาใช้ต่อได้พร้อมรหัสผ่านและ session ของทุกคน ตัว migrator เริ่มจาก schema ว่าง และไม่รับช่วงดูแลฐานข้อมูลที่ Flyway สร้างไว้

**Logout แล้ว access token ยังใช้ได้อยู่** logout ปิด session จากการ login ครั้งนั้น แต่ access token ที่ถืออยู่ยังใช้ได้จนหมดอายุ (ค่าเริ่มต้น 15 min) ส่วนการเปลี่ยนรหัสผ่านมีผลทันที เพราะ token มี `token_version` ของ user ติดไปด้วย และทุก request ตรวจค่านี้ด้วยการค้น primary key 1 ครั้ง

**Rate limit คิดแยกกันในแต่ละ process** ตัวนับเก็บอยู่ในหน่วยความจำ ถ้ารัน 3 replica ก็จะรับได้รวม 3 เท่าของโควตา โดยทั่วไปใช้ได้เมื่ออยู่หลัง load balancer ที่ทำ rate limit ด้วย ถ้าไม่มีให้เปลี่ยนไปใช้ตัวจำกัดที่เก็บตัวนับใน Redis

**ถ้าไม่มี token แล้วเรียก route ที่ไม่มีอยู่ จะได้ 401 แทน 404** server จะไม่เปิดเผยว่ามี route ไหนอยู่บ้าง ถ้ามี token ที่ valid แล้วเรียก route ที่ไม่มีอยู่ จะได้ 404

**ทำไมเลือก Argon2id แทน bcrypt?** bcrypt อ่านรหัสผ่านแค่ 72 bytes แรก ซึ่งเท่ากับอักษรไทย 24 ตัว ระบบจะ normalize รหัสผ่านแบบ NFKC ก่อน เพื่อให้สระอำที่พิมพ์เป็นอักขระเดียวหรือแยกเป็น 2 อักขระยังตรงกัน

**cargo-deny ข้าม advisory 2 รายการ** ดูเหตุผลของแต่ละรายการได้ใน `deny.toml` รายการแรกเป็น bug ของ curve25519-dalek ที่เกิดเฉพาะใน backend AVX-512 ซึ่งเวอร์ชัน 4 เปิดใช้เฉพาะเมื่อ compile ด้วย nightly (starter นี้ build ด้วย stable ส่วนการแก้ bug ต้องใช้ ed25519-dalek 3 ซึ่ง jwt-compact 0.8 ยังไม่รองรับ) อีกรายการเป็นประกาศ “unmaintained” ของ chrono ซึ่งเป็น dependency ที่มาจาก sqlx และ jwt-compact

**embedded database จะติดไปกับ production ได้ไหม?** ไม่ได้ เพราะ `localpg` เป็น crate แยกใน workspace และมีเพียง `tools/dev` กับ test เท่านั้นที่ใช้ crate นี้

## ที่มาของไอเดีย

ก่อนลงมือเขียน เราอ่านโค้ด Rust service ที่คนใช้ศึกษากันจริง แล้วเลือกแนวทางที่หลายโปรเจกต์ใช้ตรงกัน

- ตัวอย่างของ [tokio-rs/axum](https://github.com/tokio-rs/axum) กำหนดเองว่าจะแปลง request ที่ถูกปฏิเสธเป็น error แบบไหน เก็บข้อมูล peer จาก socket และควบคุม connection ของ hyper โดยตรงเพื่อจำกัด header และรอให้งานที่รับไว้เสร็จตอนปิดระบบ starter นี้เพิ่มการจำกัดจำนวน connection และกำหนดเวลารอปิดระบบ ซึ่งไม่มีในตัวอย่าง
- [LukeMathWalker/zero-to-production](https://github.com/LukeMathWalker/zero-to-production) ตรวจรหัสผ่านนอก async executor ทำงานเทียบเท่าการตรวจรหัสผ่านแม้ไม่พบ email และทดสอบผ่าน listener จริงกับฐานข้อมูลที่แยกไว้สำหรับ test
- [launchbadge/realworld-axum-sqlx](https://github.com/launchbadge/realworld-axum-sqlx) ให้แต่ละ feature ดูแล router ของตัวเองแล้วนำมารวมกันที่ระดับบนสุด แชร์ handle ของ pool ได้โดยใช้ทรัพยากรน้อย และแปลง error ที่แยกประเภทไว้เป็น response ที่ชั้น HTTP
- [loco-rs/loco](https://github.com/loco-rs/loco) กำหนดหน้าที่ของ process (all, api, identity) ครั้งเดียวก่อนสร้าง listener
- [rust-lang/crates.io](https://github.com/rust-lang/crates.io) ทดสอบกรณีที่ติดต่อฐานข้อมูลไม่ได้แล้วกลับมาใช้ได้อีกครั้ง และวัดการใช้ pool ขณะที่มีการถือ connection อยู่จริง
- [go-starter-production](https://github.com/nuttakulsv/go-starter-production) เป็นที่มาของพฤติกรรมที่ starter นี้ทดสอบเทียบกันเคสต่อเคส รวมถึง test สำหรับ race และฐานข้อมูลที่ใช้ได้โดยไม่ต้องตั้งค่า

## เครดิต

- refresh token rotation พร้อม reuse detection อ้างอิงแนวทาง OAuth 2.0 Security Best Current Practice ([RFC 9700](https://www.rfc-editor.org/rfc/rfc9700))
- error response ใช้รูปแบบตาม [RFC 9457](https://www.rfc-editor.org/rfc/rfc9457)
- parameter สำหรับ hash รหัสผ่านอ้างอิงจาก [OWASP Password Storage Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html)
- [zonky embedded-postgres](https://github.com/zonkyio/embedded-postgres) เผยแพร่ PostgreSQL binary ที่ทำให้ใช้ฐานข้อมูลได้ทันทีโดยไม่ต้องตั้งค่า

## สัญญาอนุญาต

[MIT](LICENSE)