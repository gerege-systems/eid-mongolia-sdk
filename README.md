Монгол · [English](README.en.md) · [中文](README.zh-CN.md)

# @gerege-systems/eid-mongolia-sdk

**e-ID Mongolia** (Монгол Улсын иргэний цахим үнэмлэх) Relying Party SDK — иргэнээр утсаар нь нэвтрэлт
(authentication) ба хууль ёсны цахим гарын үсэг (qualified signature) хийлгэх Node.js/TypeScript сан.
RP-API v3, Smart-ID нийцтэй. Бүрэн баримт: <https://developer.eidmongolia.mn/>.

> ⚠️ SDK **backend**-д ажиллана: бүх дуудлага API secret (`rp_sk_…`)-ээр баталгаажна, secret-ийг браузер/гар утсанд
> хэзээ ч задлахгүй. Браузерт зөвхөн таны backend-ийн өгсөн холбоос/QR/товч харагдана — «eID-ээр нэвтрэх» товч
> (`/button`) ч таны backend-ийг л дуудна (§1a). `@gerege-systems/eid-mongolia-sdk/browser` нь зөвхөн
> `isMobileUserAgent` ба алдааны классуудыг гаргана (legacy `deviceLink`/`openOrShowQR` 0.16.0-д хасагдсан, §4). Үл хамаарах: `@gerege-systems/eid-mongolia-sdk/pades` (клиент талын PDF
> гарын үсэг, secret-гүй) хөтөч болон Node-д ажиллана (§3d).

## Суулгах

```bash
npm install @gerege-systems/eid-mongolia-sdk
```

Node.js ≥ 18 (global `fetch`, `node:crypto`) — бүх entry (`.`, `/browser`, `/button`, `/pades`; `/convert`, `/repair` зөвхөн хөтөч, §3e, §3j), CI-д Node 18 / 20 / 22-оор шалгагдана.
`/pades` мөн орчин үеийн хөтөчид (Web Crypto) ажиллана.

## 1. RP бүртгүүлэх

RP-г eID Mongolia-гийн оператор бүртгэнэ — хүсэлтээ <eIDsupport@gerege.com> эсвэл 7777-3773-аар гаргана
(нийтийн `POST /v3/rp-applications` 2026-10-14-нөөс засвартай: `503 rp_applications_maintenance`). Оператор
баталсны дараа **relyingPartyUUID** ба **API secret** (`rp_sk_…`) олгогдоно; secret **зөвхөн нэг удаа** харагдана.
Шаардлагатай мэдээлэл (байгууллага, зорилго `AUTH`/`SIGN`, `callbackHosts`…):
<https://developer.eidmongolia.mn/#registration>.

## 1a. «eID-ээр нэвтрэх» — нэг товч

Smart-ID-тэй RP-үүдийн хэв маяг: хөтөчид **нэг товч**, бүх eID дуудлага таны **backend**-д (API secret-ээр). SDK хоёр
хэсэг өгнө — backend-ийн бэлэн урсгал `createEidLogin` ба хөтчийн товч `@gerege-systems/eid-mongolia-sdk/button`.
Доорх нь §2/§4-ийн RP-API (device link v3, push, `ResponseValidator`)-ийг л ашиглана; тусдаа протокол биш.

| Хаана | Юу болно |
|---|---|
| Desktop хөтөч | Цонх: QR (~1–2 секунд тутам шинэчлэгдэнэ — status long-poll ≤ 1 с + 1 с) + баталгаажуулах код + «Хүсэлтийн хугацаа m:ss» (сүүлийн 30с анхааруулах өнгө) + «Регистрийн дугаараар нэвтрэх» товч (ижил цонхонд доош дэлгэгдэх push хэсэг), шууд төлөв |
| Утасны хөтөч | Товч → `start?mode=web2app` → сервер 302 → eID апп (Web2App). Апп баталгаажуулаад `/auth/eid/callback` руу буцаана |
| Backend | session эхлүүлэх, QR угсрах (`sessionSecret` серверт), poll, `validateAuth` (гинж + ACSP_V2 + `flowType` + Web2App-д `userChallengeVerifier`) → таны `onSuccess` |

**Endpoint-ууд** (`/auth/eid` дор — eID сервер Web2App буцах замыг үргэлж `/auth/eid/callback` болгож нормчилдог):

| | Хүсэлт | Хариу |
|---|---|---|
| `POST /auth/eid/start` | `{"mode":"qr"}` эсвэл `{"mode":"push","idCode":"УБ12345678"}` (JSON заавал) | `{mode, vc, qr?, expiresIn}` + `Set-Cookie: __Host-eid_login` |
| `GET /auth/eid/start?mode=web2app` | утасны хөтөч (товчны навигаци) | `302` → eID апп |
| `GET /auth/eid/status` | cookie | `PENDING` (+шинэ `qr`, `expiresIn`) · `WAIT_CALLBACK` · `OK` (`redirect`, `data`) · `FAILED` (`error`) · `EXPIRED` |
| `GET /auth/eid/callback` | апп буцаана: `?sessionId&userChallengeVerifier` | `303` → `onSuccess`-ийн `redirect` / `successRedirect`, алдаа бол `failureRedirect?eid_error=<код>` |

**Backend** (нэг instance-ийг модулийн түвшинд):

```ts
import { EidClient, NATIONAL_ROOT_CA_PEM, createEidLogin } from "@gerege-systems/eid-mongolia-sdk";

const eid = new EidClient({
  credentials: { rpUUID: process.env.EID_RP_UUID!, rpName: "Интернэт банк", apiSecret: process.env.EID_SECRET! },
  // Root (01) — итгэлийн тулгуур; завсрын 02 → 03 → 04 нь SDK-д суусан (CITIZEN_INTERMEDIATES_PEM, анхдагч).
  trust: { trustAnchorsPem: [NATIONAL_ROOT_CA_PEM] },
});

export const eidLogin = createEidLogin({
  client: eid,
  callbackUrl: "https://bank.example.mn/auth/eid/callback", // host нь RP-ийн callbackHosts-д; утасны урсгалд заавал
  async onSuccess(id) {
    // id.etsi (PNOMN-…) — хэрэглэгчийг ҮҮГЭЭР таньна; id.givenName/surname (латин), id.person (кирилл, байвал)
    // id.sessionId, id.documentNumber, id.certificateDerB64 — дараагийн алхамд (гарын үсэг, гэрчилгээ холбох)
    const user = await users.findOrCreateByEtsi(id.etsi);
    const sid = await sessions.create(user.id); // ШИНЭ session (session fixation)
    return {
      redirect: "/dashboard",
      headers: { "Set-Cookie": `app_session=${sid}; Path=/; HttpOnly; Secure; SameSite=Lax` },
    };
  },
  // store: redisStore,            // олон instance / serverless бол (анхдагч — процессын санах ой)
  // rateLimit: { start: (key) => redisLimiter.allow(key) }, // анхдагчтай нэгтгэгдэнэ (push 3/мин хэвээр) — доор «Хязгаарлалт»
  trustProxy: 1, // handle(Request)-д клиент IP: nginx/LB нэг hop бол 1 (доор «Клиент IP»)
  onEvent: ({ kind, sessionId, meta }) => audit.record(`auth.eid_${kind}`, sessionId, meta), // таны аудит
  // auditKey: process.env.EID_AUDIT_KEY, // pushKey-ийг instance/restart хооронд тогтвортой болгох
});
```

Next.js App Router — `app/auth/eid/[action]/route.ts`:

```ts
import { eidLogin } from "@/lib/eid";
export const dynamic = "force-dynamic";
export const GET = (req: Request) => eidLogin.handle(req);
export const POST = (req: Request) => eidLogin.handle(req);
```

**Клиент IP** (`start:<ip>` хязгаар). Web-standard `Request`-д IP байдаггүй — `handle(req)` ашиглаж байвал аль нэгийг өг:

- `trustProxy: n` — итгэмжит reverse proxy-ийн ард: `X-Forwarded-For`-ийн **баруунаас n** дахь утга (n = таны proxy-ийн тоо),
  XFF байхгүй бол `X-Real-IP`. `true` = XFF-ийн зүүн утга (proxy нь клиентийн XFF-ийг дарж бичдэг үед л). Proxy-гүй
  үед бүү асаа — header-ийг клиент хуурамчаар илгээнэ.
- `getClientIp: (req) => …` — платформын IP (Bun `server.requestIP(req)?.address`, Deno `info.remoteAddr.hostname`,
  Vercel `req.headers.get("x-real-ip")`). `trustProxy`-оос давуу.

Аль нь ч үгүй бол IP-ээр хязгаарлахгүй (эхний хүсэлтэд `onError`-оор нэг удаа анхааруулна). `handleRequest`-д `req.ip`
(Express `req.ip`, `app.set("trust proxy", …)`-тэй) шууд хэрэглэгдэнэ. Go: `eidlogin.Config.ClientIP` (`eidlogin.ForwardedClientIP(n)`) — ижил дүрэм.

**Хязгаарлалт** (`rateLimit`). Түлхүүр: `start:<ip>` (IP мэдэгдэж байвал; IPv6 → `/64` угтвар; `trustProxy` / `getClientIp` тохируулсан ч IP хоосон бол нийтийн `start:unknown`), `push:<pushKey>` (0.50.0-аас регистр биш аудитын HMAC); татгалзвал 429 + `Retry-After: 60`.
Анхдагч `defaultRateLimit` = `{ start: { limit: 20, windowMs: 60_000 }, push: { limit: 3, windowMs: 60_000 } }` — нэг
IP-ээс минутад 20 эхлэл (0.19.0-аас; IP мэдэгдэж байвал — `req.ip` / `trustProxy`), нэг дугаарт минутад 3 мэдэгдэл
(MFA fatigue). Санах ойн хязгаарлагч төрөл тус бүрд ≤ 10 000 түлхүүр: дүүрвэл цонх нь өнгөрсөнийг цэвэрлэж, хоосроогүй (`maxKeys`)
бол **шинэ** түлхүүрүүдийг нэг нийтийн overflow bucket-д тоолно (0.50.0-аас; өмнө нь 429) — байгаа тоолуурыг хэзээ ч арилгахгүй тул олон IP/дугаараар
дүүргэж хязгаарыг тойрох боломжгүй. `memoryLoginStore(max = 10_000)` ч мөн адил: дүүрвэл start 503 `{ error: "busy" }`,
эхэлсэн нэвтрэлтийг устгахгүй. Олон instance бол Redis store/limiter.

- **Объект** `{ start?, push? }` — анхдагчтай **нэгтгэгдэнэ**: өгсөн төрөл анхдагчийг дарна, өгөөгүй нь анхдагчаараа үлдэнэ.
  Утга: `{ limit, windowMs }` (процессын санах ойн гулсах цонх), `(key) => boolean | Promise<boolean>` (Redis г.м.),
  эсвэл `false` (тухайн төрлийг хязгаарлахгүй). Өөр түлхүүр → `createEidLogin` throw.
- **Функц** `(key) => …` — бүх түлхүүрт дуудагдана, анхдагч хязгаар **дээр нэмэгдэнэ** (хоёулаа зөвшөөрөх ёстой).
  Анхдагчийг сулруулах/солих бол объектоор тухайн төрлийг өг (`{ push: … }`).

```ts
import { defaultRateLimit } from "@gerege-systems/eid-mongolia-sdk";
rateLimit: { start: { limit: 60, windowMs: 60_000 } },             // NAT-ын ард олон хэрэглэгчтэй бол; push 3/мин хэвээр
rateLimit: { start: false },                                       // start-ийг өөрийн давхаргад (nginx/gateway) хязгаарладаг бол
rateLimit: { ...defaultRateLimit, start: (k) => redis.allow(k) },  // ижил — анхдагчийг илэрхий бичсэн
rateLimit: { push: (k) => redis.allow(k, 3, 60) },                 // олон instance: push-ийг Redis-ээр солино
```

Go: `eidlogin.Config.RateLimits` (`map[string]eidlogin.RateRule{"start": {Max: 20, Window: time.Minute}}`,
`eidlogin.DefaultRateLimit()`) — ижил нэгтгэл; `Config.RateLimit` функц мөн анхдагч дээр нэмэгдэнэ.

Express:

```ts
app.use("/auth/eid", express.json(), async (req, res) => {
  const r = await eidLogin.handleRequest({ method: req.method, url: req.originalUrl, headers: req.headers, body: req.body, ip: req.ip });
  res.status(r.status).set(r.headers).send(r.body);
});
```

**Хөтөч** — Web Component (React/Vue/энгийн HTML аль нь ч):

```html
<script type="module">import "@gerege-systems/eid-mongolia-sdk/button";</script>
<eid-login-button start-url="/auth/eid/start" status-url="/auth/eid/status" lang="mn"></eid-login-button>
<script type="module">
  document.querySelector("eid-login-button").addEventListener("eid-login-success", (e) => {
    // e.detail = { state: "OK", redirect, data } — preventDefault() хийвэл redirect хийхгүй
  });
</script>
```

эсвэл `mountEidLoginButton(el, { startUrl, statusUrl, lang: "en", theme: "auto", successUrl, label, icon, variant, onSuccess, onError })`.

| Атрибут (`mount…` сонголт) | Утга | Анхдагч |
|---|---|---|
| `start-url` (`startUrl`), `status-url` (`statusUrl`) | backend endpoint | — (заавал) |
| `lang` | `mn` \| `en` \| `ru` \| `zh` \| `fr` \| `es` \| `ar` (eID аппын хэлнүүд; `zh-CN` г.м. → үндсэн хэл; бусад → `mn`). `ar` → цонх `dir="rtl"` | `mn` |
| `mode` | `auto` (утас → Web2App, бусад → QR цонх) \| `qr` \| `app` | `auto` |
| `theme` | `auto` \| `light` \| `dark` | `auto` |
| `success-url` (`successUrl`) | backend redirect өгөөгүй үед шилжих URL | — |
| `label` | товчны текст; `""` → зөвхөн лого | i18n: «e-ID-ээр нэвтрэх» / «Log in with e-ID» |
| `icon` | `eid` («e-ID» wordmark, inline SVG `fill: currentColor` — товч / гарчгийн текстийн өнгөөр light / dark-ийг дагана; өндөр товчинд 16px, зөвхөн-лого үед 12px, цонхны толгойд 20px; анхдагч текстэй үед лого «e-ID»-г орлоно: [e-ID] нэвтрэх, бүтэн нэр `aria-label`-д) \| `none` (логогүй, бүтэн текст) | `eid` |
| `variant` | `default` (лого + текст) \| `icon` (зөвхөн лого, 44×44) | `default` |
| `aria-label` | товчны хүртээмжийн нэр (дэлгэц уншигч) | зөвхөн-лого үед `label` эсвэл i18n текст |

`label`, `icon`, `variant`, `aria-label`, `lang` өөрчлөгдөхөд товч шууд шинэчлэгдэнэ. `icon="none"` ба текстгүй
(`variant="icon"` эсвэл `label=""`) хослол нь хоосон товч болохгүй — анхдагч текст харагдаж, console-д нэг удаа анхааруулна.
Үйл явдал: `eid-login-success`, `eid-login-error` (доор).

**`eid-login-error`** (0.20.0) — start амжилтгүй болох эсвэл нэвтрэлт амжилтгүй дуусах бүрд (`bubbles: true`,
`composed: true` — shadow DOM-оос гадагш). `detail`:

| Талбар | Утга |
|---|---|
| `error` | код эсвэл төрөл (`EXPIRED`, `USER_REFUSED…`, `VALIDATION` …) — өмнөх хувилбартай ижил |
| `status` | start-ийн HTTP статус; сүлжээний алдаанд `0`; poll-ийн алдаанд `null` |
| `code` | хариуны `error`/`code`, эсвэл `HTTP_<статус>` / `NETWORK` |
| `retryAfter` | `Retry-After` (секунд) эсвэл `null` |

429 / 503 (`{"error":"busy"}`) үед товч «Систем завгүй — N сек дараа дахин оролдоно уу» / "Service busy — try again in N s"
гэж `Retry-After`-оор (анхдагч 30 с) тоолж, дуустал «Дахин оролдох» (push маягтад «Мэдэгдэл илгээх») идэвхгүй байна.

```js
document.querySelector("eid-login-button").addEventListener("eid-login-error", (e) => {
  const { status, code, retryAfter } = e.detail;
  if (status === 429 || status === 503) console.warn(`eID busy (${code}), retry in ${retryAfter ?? 30}s`);
});
```

Гадны хамааралгүй (QR encoder дотроо), цонх нь focus trap, Esc, `aria-live` төлөвтэй.
Цонх нь нативи `<dialog>` + `showModal()` (browser top layer) — RP хуудасны өвөг элементийн `transform`/`filter`/`backdrop-filter`/`overflow` нөлөөлөхгүй; `showModal` үгүй хөтөчид `position: fixed` overlay-д унана.

**Дизайн, theme.** Дизайн нь eID нэвтрэх хуудсынх (лого, өнгө). Фонт нь хуудаснаас өвлөгдөнө (товч, цонх, input бүгд).
`theme="auto"` үед дараалал: хуудасны `html[data-theme="dark|light"]` → `html.dark` / `html.light` → OS
(`prefers-color-scheme`); хуудас theme солиход (MutationObserver) шууд дагана. `theme="light|dark"` нь хуудсыг давна.
Өнгө, радиусыг CSS хувьсагчаар дарна. `--eid-*` нь зөвхөн **оролт** (shadow дотор тодорхойлогддоггүй) тул хуудасны
аль ч түвшинд (`:root`, эцэг элемент, `eid-login-button`) өгсөн утга өвлөгдөж **light ба dark хоёуланд** үйлчилнэ;
`--eid-<нэр>-dark` нь зөвхөн dark-д, `--eid-<нэр>`-ээс давуу. Аль нь ч үгүй бол eID-ийн анхдагч (доорх хүснэгт) — fallback л.
Dark-ийн дараалал: `--eid-<нэр>-dark` → `--eid-<нэр>` → dark анхдагч.

```css
:root {                                   /* эсвэл eid-login-button { … } */
  --eid-accent: var(--brand);             /* хоёр theme-д */
  --eid-accent-dark: var(--brand-400);    /* зөвхөн dark-д (өгөхгүй бол --eid-accent) */
  --eid-radius: 6px; --eid-radius-lg: 8px;
}
eid-login-button::part(button) { width: 100%; }  /* part: button, icon, label, dialog (backdrop — зөвхөн fallback-д) */
eid-login-button::part(label) { font-weight: 600; }
eid-login-button::part(icon) { height: 18px; }
```

| Хувьсагч (`-dark` хувилбартай) | Юунд | Light анхдагч | Dark анхдагч |
|---|---|---|---|
| `--eid-accent` | үндсэн товч | `oklch(0.534 0.2 259)` | `oklch(0.64 0.15 259)` |
| `--eid-logo` | **deprecated (0.38.0)** — үл хэрэгжинэ; 0.40.0-оос wordmark `currentColor` (товч / гарчгийн текстийн өнгө) | — | — |
| `--eid-accent-fg` | үндсэн товчны текст | `#fff` | `hsl(229 50% 6%)` |
| `--eid-accent-subtle` | алхмын дугаарын дэвсгэр | `oklch(0.97 0.03 259)` | `oklch(0.24 0.06 259)` |
| `--eid-accent-subtle-fg` | алхмын дугаар | `oklch(0.474 0.19 259)` | `oklch(0.82 0.1 259)` |
| `--eid-ring` | focus | `oklch(0.604 0.2 259)` | `oklch(0.68 0.15 259)` |
| `--eid-bg` | цонх, outline товч, input | `hsl(0 0% 100%)` | `hsl(229 50% 6%)` |
| `--eid-bg-subtle` | — (нөөц) | `hsl(210 40% 98%)` | `hsl(222 47% 9%)` |
| `--eid-bg-muted` | hover | `hsl(210 40% 96%)` | `hsl(217 33% 13%)` |
| `--eid-fg` | текст | `hsl(222 47% 11%)` | `hsl(210 40% 98%)` |
| `--eid-fg-muted` | хоёрдогч текст | `hsl(215 19% 35%)` | `hsl(213 27% 84%)` |
| `--eid-fg-subtle` | тайлбар, placeholder | `hsl(215 16% 45%)` | `hsl(215 20% 65%)` |
| `--eid-border` | цонх, QR, тусгаарлагч | `hsl(214 32% 91%)` | `hsl(217 33% 17%)` |
| `--eid-border-strong` | outline товч, input | `hsl(213 27% 84%)` | `hsl(215 20% 45%)` |
| `--eid-warning-bg` / `-border` / `-fg` | сүлжээний анхааруулга | `hsl(48 100% 96%)` / `hsl(45 95% 78%)` / `hsl(23 75% 33%)` | `hsl(20 60% 10%)` / `hsl(22 70% 26%)` / `hsl(40 92% 65%)` |
| `--eid-danger-fg` | алдаа | `hsl(0 74% 42%)` | `hsl(0 91% 71%)` |
| `--eid-radius` / `--eid-radius-lg` (theme-гүй) | булан | `6px` / `8px` | — |

**eID аппын доод хувилбар.** `flowType` бэхлэлт (device link v3) ба Web2App-ийн `userChallengeVerifier` нь
**iOS 2.2.3 (build 59)**, **Android 2.2.3 (versionCode 60)**-аас эхэлсэн. eID сервер 2026-10-07-оос legacy холбоосыг
бүрэн хассан (v3-гүй session-д утас `DEVICE_LINK_REQUIRED`) бөгөөд доод хувилбарыг `/mobile/app-config`-оор албадан
шинэчлүүлдэг: Android 2026-10-07-оос ≥ 70 (төхөөрөмжийн баталгаатай), 2026-10-20-ны байдлаар iOS ≥ 2.2.8,
Android ≥ 91 (`curl https://ca.eidmongolia.mn/mobile/app-config`). Иймд гарын үсэг зурж чадах бүх апп эдгээрийг дэмжинэ —
RP талд нэмэлт шалгалт хэрэггүй. Эх сурвалж: eID CA-ийн `docs/DEVICE_LINK_V3.md` §5, §7; changelog
`2026-10-02-ios-min-version-2-2-3`, `2026-10-07-android-min-70`.

**Аюулгүй байдал.**

- `sessionToken`, `sessionSecret`, `rpChallenge` серверт (store) үлдэнэ; хөтөчид зөвхөн HttpOnly, Secure, SameSite=Lax cookie
  (`<sessionId>.<binding>`, store-д binding-ийн SHA-256). Status ба callback зөвхөн нэвтрэлтийг **эхлүүлсэн хөтөчид** хариулна —
  өөр хөтчид нээгдсэн callback URL (verifier-тэй ч) хүлээн авагдахгүй (login CSRF).
- `start` POST нь JSON заавал (simple request биш → cross-origin preflight), `Sec-Fetch-Site: cross-site` → 403.
- `OK` нь зөвхөн `validateAuth` амжилттай үед: QR → `flowType=QR`, push → `Notification`, утас → `Web2App` + callback-ийн
  `userChallengeVerifier`. Web2App session-ийг poll дуусгахгүй (`WAIT_CALLBACK`). `onSuccess` нэг session-д нэг л удаа
  (store-ийн `delete` атомар байх ёстой — Redis `DEL`).
- `onSuccess`-ийн `data` хөтөчид очно — нууц бүү оруул.
- **Регистрийн oracle хаалт (decoy + доод хугацаа, анхдагчаар асаалттай).** eID push-ийг дугаарын шалтгаанаар татгалзвал
  (eID-ийн өөрийн JSON 4xx — танихгүй / ашиглах боломжгүй дугаар) бодит push-тэй **ижил** хариу: `{mode, vc (санамсаргүй
  5 оронтой — eID-тэй ижил хэлбэр), expiresIn}`, ижил cookie; `status` нь eID-ээс асуулгүй `pollMs`-ийн хугацаанд барьж
  `PENDING`, TTL-ийн дараа `EXPIRED` — утсаа аваагүй иргэнтэй ялгаагүй (бодит push-ийн CA `TIMEOUT` ч `EXPIRED` болно). Push start-ийн хариу бүр (бодит, decoy, 502)
  `pushFloorMs`-оос (анхдагч 1000) хурдан гарахгүй — decoy-г цагаар ялгахгүйн тулд (`handle(Request)`-д хүсэлт тасарвал
  хүлээхгүй; `handleRequest`-д `signal` өг). Хязгаар (`push:<pushKey>`, `start:<ip>`) decoy-д ч үйлчилнэ; хязгаарлагчийн 429 ба 400
  (`invalid_id` — хэлбэрийн алдаа, бүртгэлээс хамааралгүй) нь floor-гүй (eID-ийн 429 ба 503 `busy` floor-той). eID-ийн 5xx, холболтын алдаа, JSON бус 4xx (eID-ийн
  өмнөх proxy, ж: mTLS татгалзал), 401/403 (RP-ийн нууц/эрх) ба 429 нь **decoy биш** — `502 eid_unavailable` / `429` (eID
  порталын зан: тасалдлыг decoy-оор нуувал иргэн дуусахгүй spinner харна; эдгээр нь дугаараас хамаардаггүй тул oracle
  биш). Унтраах: `decoy: false`, `pushFloorMs: 0` — **⚠️** тэгвэл `/start` нь «энэ регистр eID-д бүртгэлтэй эсэх»-ийг
  нэвтрээгүй хэнд ч хэлнэ; зөвхөн дотоод/тестийн орчинд.
- **Хугацаа (`ttlMs`, анхдагч 120 000) CA-ийн session-оос урт байхгүй.** QR / Web2App: `expiresIn`, cookie `Max-Age`,
  store = min(`ttlMs`, CA-ийн start хариуны `expiresAt` − одоо). Push (бодит ба decoy **ижил**): min(`ttlMs`, discovery
  `sessionTtl.auth`) — decoy-д CA хариу байхгүй тул CA-ийн `expiresAt`-аас бус discovery-оос (`client.auth.sessionTtl()`,
  10 мин кэш, алдаа бол `onError` + 1 мин-ийн дараа дахин) — хугацааны зөрүү oracle болохгүй. Хуучин CA (discovery-д
  `sessionTtl` алга): бодит push-ийн `expiresAt`-аас ажигласан утгыг дараагийн decoy авна (±1 с); анхны бодит push-ээс
  өмнө `ttlMs`.
- **Гэрчилгээний цуцлалт (OCSP, анхдагчаар асаалттай).** `validateAuth`-ийн дараа, `onSuccess`-ийн өмнө иргэний гэрчилгээг
  түүний AIA-д бичигдсэн OCSP responder-оос асууна (`revocation`, анхдагч `ocspRevocationChecker()`; хариу олгогч эсвэл
  түүний OCSPSigning responder-ийн гарын үсэгтэй, энэ serial-ийн, thisUpdate ≤ 48 цаг, good-ийг 5 мин кэшлэнэ). `revoked`,
  мөн `unknown` (олгогч энэ гэрчилгээг олгоогүй) → `FAILED` / `VALIDATION` (500 биш), `onSuccess` дуудагдахгүй. Хариугүй
  (timeout 2 с, 5xx, AIA алга, шалгалт унасан хариу): `revocationMode` анхдагч `"soft-fail"` — зөвшөөрч `onError`-оор
  анхааруулна, `identity.revocation = "unchecked"` (eID порталын `EID_OCSP=soft`: CA-ийн responder унавал бүх иргэн
  түгжигдэхгүй; утас session-ийг батлахад CA секундын өмнө хүрэх боломжтой байсан); `"hard-fail"` → `FAILED` /
  `VALIDATION`. `revocation: false` — **⚠️** цуцалсан (хулгайлагдсан утасны) гэрчилгээгээр нэвтэрнэ.
- **Аудит — `onEvent({ kind, sessionId, meta })`** (await хийгдэнэ, алдаа нь `onError` руу): `push_sent` (meta `decoy` —
  зөвхөн таны аудитад, хөтөч рүү хэзээ ч), `push_limited`, `refused` (иргэн татгалзсан), `expired` (TIMEOUT / eID-д
  олдохгүй), `unverified` (`reason`: `validation` | `revoked` | `revocation_unavailable`), `flow_refused` (Web2App callback
  өөр хөтчид), `success` (`flow`, `revocation`), `failed` (бусад `endResult`). meta-д `mode`; токен/нууц, регистрийн дугаар
  орохгүй — push-д `pushKey` = HMAC-SHA256(`auditKey`, дугаар)-ын 32 hex (`auditKey` алга бол процесс бүрт санамсаргүй).
- Олон instance / serverless (Vercel г.м.) дээр анхдагч санах ойн store ажиллахгүй — `EidLoginStore` (`get`/`set`/`delete`)-ийг Redis-ээр.
- `onSuccess` дуудагдахаас ӨМНӨ tx store-оос атомар устгагдана (нэг удаагийн баталгаа) — `onSuccess` дотор store-оос бүү
  унш; хэрэгтэй бүхэн `identity`-д (`sessionId`, `documentNumber`, `certificateDerB64`, …).

**Redis store** (SDK нэмэлт хамааралгүй — жишээ нь `ioredis`):

```ts
import { Redis } from "ioredis";
import type { EidLoginStore, EidLoginTx } from "@gerege-systems/eid-mongolia-sdk";

const redis = new Redis(process.env.REDIS_URL!);
const key = (sid: string) => `eid:login:${sid}`;

export const redisStore: EidLoginStore = {
  async get(sid) {
    const v = await redis.get(key(sid));
    return v ? (JSON.parse(v) as EidLoginTx) : undefined;
  },
  async set(sid, tx, ttlMs) {
    await redis.set(key(sid), JSON.stringify(tx), "PX", ttlMs);
  },
  async delete(sid) {
    return (await redis.del(key(sid))) === 1; // DEL атомар — зэрэг хоёр status-ийн зөвхөн нэг нь onSuccess дуудна
  },
};
```

Tx-д `sessionSecret` (QR угсрах материал) байдаг — Redis-ийг сүлжээнээс хаалттай, TLS/AUTH-тай ашигла.

## 2. Нэвтрэлт (push)

```ts
import { EidClient, NATIONAL_ROOT_CA_PEM } from "@gerege-systems/eid-mongolia-sdk";

const eid = new EidClient({
  // baseUrl анхдагч https://rp.eidmongolia.mn (RP-API, /v3-гүй) — mTLS-тэй RP ч мөн энэ хост
  credentials: {
    rpUUID: process.env.EID_RP_UUID!,
    rpName: "Интернэт банк", // дэд системийн нэр, ≤ 120 тэмдэгт (CA илүүг тэмдэгтээр таслана)
    apiSecret: process.env.EID_SECRET!, // rp_sk_…
  },
  trust: { trustAnchorsPem: [NATIONAL_ROOT_CA_PEM] }, // ← Mongolian National Root CA, production-д ЗААВАЛ (завсрын 02–04 SDK-д суусан)
});

// ETSI (PNOMN-<иргэний дугаар>) / регистр / иргэний дугаар — аль нь ч болно (сервер танина)
const s = await eid.auth.notificationByEtsi("PNOMN-12345678", [
  { type: "displayTextAndPIN", displayText60: "Хаан Банк-д нэвтрэх" },
]);

showToUser(s.vc); // ← иргэний утсан дээр харагдах баталгаажуулах код (VC)

// long-poll; session-ий хугацаа дуустал хүлээнэ: expiresAt + 15 с (алга бол discovery sessionTtl, эс бөгөөс 600 с).
// CA хугацаа дууссан session-ийг COMPLETE/TIMEOUT болгоно. { maxWaitMs } өгвөл түүгээр таслана (RUNNING буцна).
const result = await eid.session.waitForResult(s.sessionId, { expiresAt: s.expiresAt });
const who = eid.validator.validateAuth(result, s.acsp!); // ← гинж + ACSP_V2 крипто-баталгаажуулна (RUNNING бол ValidationError)

console.log(who.documentNumber, who.subject); // баталгаажсан иргэн
const { name, serialNumber } = who.parsedSubject; // латин «givenName surname», "PNOMN-12345678" (givenName/surname/commonName/country…)
```

Session-ий `person` блок (CA бүртгэлээс — гэрчилгээнд байдаггүй кирилл нэр, төрсөн огноо, хүйс) гарын үсэгт **ордоггүй** —
гэрчилгээний `SERIALNUMBER`-тэй тулгаж байж итгэнэ:

```ts
import { personMatchesCertificate } from "@gerege-systems/eid-mongolia-sdk";
if (personMatchesCertificate(result.person, who.parsedSubject)) {
  const { firstName, lastName /* ЭЦГИЙН нэр */, familyName /* УРГИЙН овог */, civilId, regNo, birthDate, gender, geID,
    nationality /* «MNG» — ISO 3166-1 alpha-3, гэрчилгээний country биш; мэдэгдэхгүй бол undefined */ } = result.person!;
}
// result.raw — серверийн түүхий JSON (SDK задлаагүй талбарт)
```

Subject-ийн талбарууд (`parsedSubject`, `validateSign`-д ч мөн) нь `parseSubject(cert)`-ээс — OID 2.5.4.42/4/3/5/6/10/97,
UTF8String/PrintableString/BMPString. `parseSubject` нь зөвхөн задлалт: баталгаажаагүй гэрчилгээний нэрэнд бүү итгэ.

> **Ижил утсан дээр push хэрэглэхгүй.** Push (`notificationBy*`)-ийн хүсэлт eID аппад мэдэгдэл / «хүлээгдэж буй»
> жагсаалтаар ирдэг; Smart-ID ба eID-д Notification төрлийн device link **байхгүй** (CA `docs/DEVICE_LINK_V3.md` §3).
> Иргэн RP-ийг eID апптай ижил утсан дээр нээсэн бол push-ийн оронд **device-link Web2App** урсгал хэрэглэ
> (`auth.deviceLink*` / `signPdfDigest({ flow: "device-link" })` + `buildDeviceLink(…, "Web2App")`, §4) — товч аппыг шууд
> нээж, callback-аар буцна. Push-д «eID аппаа нээнэ үү» гэсэн текст л хангалттай.

## 3. Гарын үсэг (qualified signature)

```ts
import { sha256Base64 } from "@gerege-systems/eid-mongolia-sdk";

const digest = sha256Base64(pdfBytes); // баримтын SHA-256 (base64)

const s = await eid.sign.digestByEtsi("PNOMN-12345678", digest, [
  { type: "displayTextAndPIN", displayText60: "Зээлийн гэрээнд гарын үсэг зурах" },
]);
showToUser(s.vc);

const result = await eid.session.waitForResult(s.sessionId);
const sig = eid.validator.validateSign(result, digest); // digest-ийн эсрэг баталгаажна

console.log(sig.signatureValueB64, sig.subject);
```

`SignOptions.fileName` — баримтын нэр CA-ийн /verify хуудас, иргэний түүхэнд харагдана (заавал биш).

Device-link / push-оор эхлүүлсэн sign session-д эхлүүлсэн урсгалаа `expectedFlowType`-оор тулга (`validateAuth`-тай
ижил: зөрвөл `ValidationError`). Гуравдах параметр нь `hashAlgorithm` мөр (хуучин хэлбэр) эсвэл объект:

```ts
eid.validator.validateSign(result, digest, { expectedFlowType: "QR" }); // эсвэл "Web2App" / "App2App" / "Notification"
eid.validator.validateSign(result, digest384, { hashAlgorithm: "SHA-384", expectedFlowType: "Web2App" });
```

RAW_DIGEST_SIGNATURE-д `flowType` гарын үсэгт ордоггүй (зөвхөн digest зурагдана) — энэ нь RP-API хариуны тулгалт.

**QR / Web2App / App2App** — `eid.sign.deviceLinkByEtsi` / `deviceLinkByDocument` (`callbackUrl`-тай бол Web2App/App2App);
холбоосыг backend-д `buildDeviceLink(deviceLinkInput(s, "QR", "mon"))` (auth/cert session-д ч мөн). `s.sign`
(`SignContext`: digest, hash, алгоритм, interactions, callback)-ийг session-тэй хамт серверт хадгал.

**`expiresAt`** (ms epoch) — session дуусах мөч: CA-ийн session start хариуны `expiresAt` (RFC 3339; auth / sign /
certificate-choice бүгдэд, 2026-10-14-өөс). Хуучин CA (талбаргүй) үед sign / certificate-choice-д SDK тооцоолно — CA-ийн
анхдагч 600с (`DEFAULT_SIGN_SESSION_TTL_MS`; CA админ 60–1800с болгож болно → `signSessionTtlMs`), auth-д undefined.
Эцсийн үнэн нь `GET /session` (`TIMEOUT`). CA-ийн тохиргооны амьд утга: `client.auth.sessionTtl()` — discovery
`sessionTtl` (`{ authMs, signMs }`; хуучин CA-д 0).

**Session эхлэх алдаа** (`ApiError`-ийн дэд анги, `.code`-той): `NoSigningCertificateError` — 409
`NO_SIGNING_CERTIFICATE` (sign / certificate-choice start: иргэнд идэвхтэй төхөөрөмж / хүчинтэй
гарын үсгийн гэрчилгээ алга, session үүсээгүй); `CertChoiceInvalidError` — 409 `CERT_CHOICE_INVALID` (linked sign-ийн
certificate-choice хүчингүй / хуучирсан / ашиглагдсан → cert-choice-ийг дахин эхлүүл); `RequestInvalidError` — 400
`REQUEST_INVALID` (ж: linked-д `linkedSessionID` дутуу).

### 3.1. Гэрчилгээг урьдчилж мэдэх (client-side PAdES / CMS)

Гэрчилгээ DTBS-д (`signingCertificateV2`) ордог тул эхлээд certificate-choice, дараа нь digest-ийг **яг тэр төхөөрөмж
рүү (`documentNumber`)** зуруулна. RP-д эрх: certificate-choice — `CERT`, digest sign — `SIGN`. Олон утастай иргэнд etsi-ээр эхлүүлбэл өөр утас зурж, гарын үсэг гэрчилгээтэйгээ
таарахгүй.

```ts
const cc = await eid.sign.certificateChoiceByEtsi("PNOMN-12345678"); // эсвэл certificateChoiceDeviceLink() (QR; callbackUrl өгвөл Web2App/App2App ч)
const signer = eid.validator.validateCertificateChoice(await eid.session.waitForResult(cc.sessionId), cc.sessionId);
const dtbs = myCmsBuilder.dtbs(signer.certificate); // таных: SHA-256(signedAttrs), 32 байт, стандарт base64 (PDF бол /pades prepare)
const ix = [{ type: "displayTextAndPIN" as const, displayText60: "Гэрээнд гарын үсэг зурах" }];
const s = await eid.sign.digestForSigner(signer, dtbs, ix, { fileName: "Гэрээ.pdf" }); // linked/{documentNumber}
// QR / Web2App: eid.sign.deviceLinkForSigner(signer, dtbs, ix, { callbackUrl })
const r = await eid.session.waitForResult(s.sessionId);
const sig = eid.validator.validateSign(r, s.sign!.digest, {
  hashAlgorithm: s.sign!.hashAlgorithm,
  expectedFlowType: "Notification",
  expectedAlgorithm: s.sign!.signatureAlgorithm, // sha256WithRSAEncryption — PSS хариуг татгалзана
  expectedCertificate: signer.certificate,       // өөр гэрчилгээгээр зурсан бол татгалзана
});
```

`digestForSigner` / `deviceLinkForSigner`-ийн анхдагч: `sha256WithRSAEncryption` + `SHA-256` (CA SplitKey RSA нь хүссэн
алгоритмаар, PKCS#1 v1.5; хуучин threshold-ECDSA credential нь үргэлж `ecdsa-with-SHA256` — `expectedAlgorithm` үүнийг
зөвхөн EC P-256 гэрчилгээтэй үед зөвшөөрнө). Digest-ийн урт hash-тай таарахгүй бол хүсэлт явахгүй.

#### Утсан дээр linked signing (буцах URL-тай)

`certificateChoiceDeviceLink({ callbackUrl })` — нэг session-оос desktop-д QR, утсан дээр Web2App товч гаргана.
`callbackUrl` нь RP-ийн `callback_hosts` жагсаалтад байх `https` URL (CA зам нь `/auth/eid/callback` болгон
хэвийн болгоно); жагсаалтад байхгүй бол CA хаяж, session зөвхөн QR болно. Утас linked SIGN дууссаны дараа л callback-ийг
нээнэ: RP-ийн өөрийн query (ж: `value=<санамсаргүй>`) хэвээр + `sessionSecretDigest` + `sessionId` (certificate-choice-ийн).

```ts
// 1) cert-choice-ийг callback-тай эхлүүл; `value`-г эхэлсэн браузерийн cookie-д хадгал
const cc = await eid.sign.certificateChoiceDeviceLink({ callbackUrl: `${origin}/auth/eid/callback?value=${value}` });
const qr = buildDeviceLink(deviceLinkInput(cc, "QR", "mon"));        // desktop (секунд тутам шинэчил)
const w2a = buildDeviceLink(deviceLinkInput(cc, "Web2App", "mon"));  // утсан дээрх товч (нэг session)
// 2) validateCertificateChoice → 3) digestForSigner(signer, …) — дээрх linked sign
const signer = eid.validator.validateCertificateChoice(await eid.session.waitForResult(cc.sessionId), cc.sessionId);
const s = await eid.sign.digestForSigner(signer, dtbs, ix);

// 4) /auth/eid/callback дээр
const ok = q.value === cookieValue && verifySessionSecretDigest(q.sessionSecretDigest, cc.sessionSecret!);
// ok бол session-ийг ЗӨВХӨН НЭГ УДАА хүлээн зөвшөөр (дахин ашиглахгүй), дараа нь linked SIGN-ий үр дүнг уншина:
const r = await eid.session.waitForResult(s.sessionId);
```

Linked SIGN session өөрөө callback-гүй. `sessionSecretDigest` = BASE64URL(SHA-256(base64-decode(`sessionSecret`))),
`userChallengeVerifier` ирэхгүй. `sessionSecret`/`sessionToken` зөвхөн backend-д.

## 3a. Байгууллагын нэрийн өмнөөс гарын үсэг (onBehalfOf)

Иргэн **өөрийн PIN2 гэрчилгээгээр** зурна; тухайн мөчид байгууллагыг төлөөлөх эрхтэйг eID **өөрийн бүртгэлээр**
шалгана (Эстонийн загвар). Энэ нь **хувь хүний квалификацтай гарын үсэг** — байгууллагын гэрчилгээ, тамга (e-Seal) биш.
e-Seal нь зөвхөн хүнгүй, автомат системийн баримтад. Урьдчилсан нөхцөл: байгууллага eID-д `ACTIVE` (захирал
аппаараа ХУР-аар холбоно), зурагч нь `ADMIN` эсвэл PIN2-оор баталгаажуулсан `MANAGER`, RP-д `SIGN` эрх.
Дэлгэрэнгүй: [developer.eidmongolia.mn](https://developer.eidmongolia.mn/).

```ts
import { ForbiddenError, ApiError, ON_BEHALF_ERROR_CODES } from "@gerege-systems/eid-mongolia-sdk";

// 1. Иргэн сүүлийн 24 цагт танай RP-ээр нэвтэрсэн байх ёстой.
const { representations } = await eid.organization.getRepresentations("PNOMN-12345678");
// → [{ orgEtsi: "NTRMN-6235972", orgName: "Гэрэгэ Системс ХХК", role: "ceo", roleLabel: "Гүйцэтгэх захирал",
//      rightType: "ADMIN", rightTypeLabel: "Админ", source: "REGISTRY", sourceLabel: "Улсын бүртгэл", … }]

// 2. PDF: §3d (клиент талын PAdES) — signPdfDigest({ …, onBehalfOf }) + prepare({ claimedRole: rep.claimedRole }).
// 3. Raw digest гарын үсэг: eid.sign.digestByEtsi(id, digest, interactions, { onBehalfOf: "NTRMN-6235972" })
//    — CMS-ийг та угсардаг тул мэдүүлсэн үүргийг (signer-attributes-v2) өөрөө нэмнэ.
try {
  /* … */
} catch (e) {
  if ((e instanceof ForbiddenError || e instanceof ApiError) && e.code) {
    // REPRESENTATION_DENIED | REPRESENTATION_PENDING | REPRESENTATION_EXPIRED | ORG_NOT_ACTIVE |
    // SIGNER_UNIDENTIFIED (403) · ORG_NOT_FOUND (404) · REPRESENTATION_REVOKED (403, бүртгэлийн үед)
  }
  throw e;
}
```

Түр алдаа — `ApiError.retryable` үнэн, `retryAfterMs`-ийн (CA-ийн `Retry-After`, секунд эсвэл огноо) дараа давтана
(`RETRYABLE_ERROR_CODES`). `headers` — хариуны header. JSON хариу 4 MiB-ээс хэтэрвэл `ResponseTooLargeError` (таслахгүй).
`getRepresentations`-ийн `raw` — серверийн түүхий JSON.

**Хүнд харуулахдаа `roleLabel` / `rightTypeLabel` / `sourceLabel` ашигла** (representations болон session-ий
`onBehalfOf`; `onBehalfOf`-д `source` байхгүй тул зөвхөн `roleLabel` / `rightTypeLabel`) — `role` (`ceo` / `founder` /
`stakeholder` эсвэл MANAGER-т бичсэн текст), `rightType` (`ADMIN` | `MANAGER`), `source` (`REGISTRY` | `MANUAL`) нь
машин утга, өөрөө орчуулахгүй. Хэл: `new EidClient({ …, language: "en" })` → дуудлага бүрд `Accept-Language`; анхдагч
илгээхгүй (сервер mn). Хуучин CA-д эдгээр талбар байхгүй.

Session-ий `onBehalfOf` блок (`role`/`roleLabel`/`rightType`/`rightTypeLabel`) нь хариу угсрах үеийн бүртгэл.

## 3b. Иргэний PKI самбар (`PKI_READ` эрх)

`eid.person.certificates(etsi)` · `devices` · `activity(etsi, { flow, limit, offset })` · `summary` · `children` — иргэн
сүүлийн 24 цагт танай RP-ээр нэвтэрсэн байх ёстой (эс бөгөөс `ForbiddenError`). Хариу бүрт `raw`.

Гэрчилгээ бүрт (0.18.0-аас) `issuedAt` (олгосон), `revokedAt?` (цуцалсан — REVOKED), `revocationReason?` (RFC 5280
нэр: `keyCompromise`, `superseded`, `cessationOfOperation` …). `status` өөрчлөгдөхгүй: сунгалт/дахин бүртгэлээр
солигдсон мөр `SUSPENDED` + `revocationReason: "superseded"` + `revokedAt` (солигдсон мөч, CA 2026-10-16-аас).

`keyMedium: "TOKEN"` мөрөнд `organization?` (байгууллагын токен) ба `tokenSerial?` — гэрчилгээ олгогдсон USB токены
серийн дугаар. Нэг токены AUTH + SIGN-ийг байгууллага/огноогоор таамаглахгүй, `tokenSerial`-аар бүлэглэ (сунгалтаар
солигдсон мөр ч өөрийн токены дугаартай). MOBILE/HSM мөрөнд болон хуучин CA-д талбар байхгүй.

```ts
const { certificates } = await eid.person.certificates(etsi);
const byToken = new Map<string, typeof certificates>(); // Map.groupBy нь Node ≥ 21 — Node 18/20-д ажиллахгүй
for (const c of certificates) if (c.tokenSerial) byToken.set(c.tokenSerial, [...(byToken.get(c.tokenSerial) ?? []), c]);
```

## 3c. USB токен

```ts
import { verifyTokenCertificates, tokenAuthDigest, tokenLimitOf } from "@gerege-systems/eid-mongolia-sdk";

// гэрчилгээ олголт (TOKEN_ISSUE эрх) — иргэн утсаараа PIN2-оор батална
const input = { signerEtsi, csrAuth, csrSign, tokenSerial: "EP2003-0042A1" }; // onBehalfOf алга = хувийн
// push-ээс ӨМНӨ: ижил оролтоор dryRun — session/push үүсэхгүй, алдааны код бодиттой ижил
const pv = await eid.token.previewCertificate(input); // pv.supersedes байвал иргэнд анхааруулж зөвшөөрүүлээд ↓
const st = await eid.token.issueCertificate(input);
// … eid.session.poll(st.sessionId) → result.tokenCertificate?.status === "ISSUED"
const res = await eid.token.certificateResult(st.sessionId);
verifyTokenCertificates(res, csrAuth, csrSign); // гэрчилгээ бүр CSR-ийн түлхүүртэй
// 409 TOKEN_LIMIT_REACHED → tokenLimitOf(err): { kind, limit, organization? }
// 409 TOKEN_IN_USE — serial өөр иргэнд; 409 TOKEN_SCOPE_CHANGE — сунгалт scope солих гэсэн (доор)
// 400 APP_ATTESTATION_INVALID — appTransaction ирсэн боловч хүчингүй (доор)

// токеноор нэвтрэх (AUTH эрх)
const ch = await eid.token.authChallenge();
const digest = tokenAuthDigest(ch.rpUUID, ch.challenge); // токен CKM_ECDSA → түүхий r||s
// 0.19.0-аас challenge-ийг бүтнээр нь өгнө (RP хадгалсан, эсвэл клиентээс буцаж ирсэн — CA challengeId-ээр тулгана):
// SDK CA-ийн OK-д дангаар итгэхгүй — r||s-ийг гэрчилгээний түлхүүрээр, rpUUID-ийг өөрийнхтэй, гэрчилгээг trust-аар
// (гинж, issuer, зориулалт auth) шалгаад дараа нь CA руу илгээнэ.
const who = await eid.token.authVerify(ch, authCertDer, rs);

// токеноор PDF: §3d — prepare() → токен CKM_ECDSA(dtbs) → r||s → complete() → registerSignature() (sessionID-гүй, medium "token")
```

**Сунгалт scope-ийг хадгална** (CA 2026-10-16, discovery `tokenCertificate.scopeLockedOnRenewal: true` —
`eid.token.certificateInfo()`): ижил `tokenSerial` дээр иргэний ACTIVE бүртгэл байвал олголт = сунгалт; байгууллагын
токен зөвхөн тэр байгууллагаар (`onBehalfOf` ижил), хувийн токен зөвхөн хувиараа. Өөр scope бол `POST` (эсвэл
батлалтын дараа `certificateResult`) 409 `TOKEN_SCOPE_CHANGE`, session-ий `tokenCertificate.errorCode` мөн ийм — override
байхгүй. Scope солих = иргэн eID апп-аас токеноо цуцлаад (`/v3/mobile/tokens/{tokenSerial}/revoke`) шинээр олгуулна;
хэрэглэгчид: «Токены төрлийг (хувийн/байгууллага) солихын тулд eID апп-аас токеныг цуцлаад шинээр олгуулна уу».

**Хувийн токены автомат солилт** (CA 2026-10-19, discovery `tokenCertificate.personalAutoSupersede: true`): хувийн
хязгаар хүрсэн үед өөр `tokenSerial`-тай шинэ хувийн токен 409 биш — `st.supersedes` (`{ tokenSerial }[]`) ирнэ; хувийн
токенд шинэ олголт амжилттай болбол (PIN2 + гэрчилгээ) өмнөх хувийн токены AUTH + SIGN superseded (4)-оор цуцлагдана.
Татгалзсан / хугацаа дууссан олголт өмнөхийг хөндөхгүй. PIN2-оос өмнө: «Таны өмнөх USB токен (EP2003-…)-ийн гэрчилгээ
хүчингүй болно». 409 `TOKEN_LIMIT_REACHED` `kind: "PERSONAL"` зөвхөн `limit: 0` (хувийн олголт хаалттай) үед;
байгууллагын токен хатуу хязгаар хэвээр.

**dryRun — push-ээс өмнөх шалгалт** (CA 2026-10-19, discovery `tokenCertificate.dryRun: true` —
`certificateInfo().dryRun`): `issueCertificate`-ийн хариунд `supersedes` ирэх үед утас руу PIN2 push явсан байдаг —
desktop дээр цуцалсан ч иргэн утсаараа баталбал хуучин токен солигдоно. Тиймээс урсгал: CSR →
`eid.token.previewCertificate(input)` (бие нь ижил + `"dryRun": true`; бүх шалгалт, ижил алдааны код — өөр CSR хостой
хүлээгдэж буй олголт `409 TOKEN_ISSUANCE_PENDING` ч; session / push / state үүсэхгүй) → `supersedes` байвал анхааруулга,
иргэн зөвшөөрөх → `issueCertificate(input)`. Хурдны хязгаар (RP, иргэн) 20/мин ба RP нийт 120/10 мин — push-ийн 3/цагийг
зарцуулахгүй. Хариунд `dryRun: true` ирээгүй бол `ValidationError` (хуучин CA танихгүй талбарт 400 буцаана).

**Апп баталгаа (`appTransaction`, заавал биш)** (CA 2026-10-19, discovery `tokenCertificate.appTransaction:
"optional"` — `eid.token.certificateInfo().appTransaction`): macOS App Store build нь StoreKit 2 `AppTransaction`-ийн
JWS (compact) мөрийг desktop-оос дамжуулна — `issueCertificate({ …, appTransaction: jws })`. CA Apple-ийн сервер рүү
дуудахгүй, offline шалгана; ирсэн бол заавал хүчинтэй, эс бөгөөс 400 `APP_ATTESTATION_INVALID` (SDK-ийн
тогтмол; аль алхам унасныг хэлэхгүй, утас руу push явахгүй). Хоосон/алга (Windows) = баталгаагүй олголт.
`MAX_APP_TRANSACTION_BYTES` (16 KiB)-аас их бол SDK илгээхгүй, `AppTransactionTooLargeError` шиднэ. Хуучин CA-д талбар
илгээвэл 400.

`/token/auth/*` нь `/.well-known/eid`-ийн `endpoints.token.auth_challenge` / `auth_verify`-д жагсаагдсан (AUTH эрх) —
гэрээний тест бусад route-ийн адил шалгана.

## 3d. PDF гарын үсэг (PAdES, клиент тал) — `@gerege-systems/eid-mongolia-sdk/pades`

**PDF eID-ийн сервер рүү ОЧИХГҮЙ** (Smart-ID / DigiDoc загвар). Баримтыг таны тал (браузер эсвэл Node) НАТИВ
TypeScript-ээр (WASM-гүй, Web Crypto) угсарна; CA зөвхөн 32 байт DTBS-д гарын үсгийн session (ердийн
`RAW_DIGEST_SIGNATURE`) ба CMS-ийн бүртгэлийг хийнэ. Гаралт: PAdES-BASELINE-LT (цагийн тэмдэг tsa.timeserver.mn, OCSP/CRL
DSS-д), Adobe / EU DSS-д «LTV enabled», баталгаажуулах (QR) хуудастай (mn анхдагч / en). Go reference
(`eid-mongolia-sdk-go/pades`, профайл `pades-client/1`)-тэй **байт-ижил** — conformance golden-оор CI-д шалгагдана.

| Функц | Хаана | Тайлбар |
|---|---|---|
| `prepare(pdf, { signerCert, claimedRole?, verifyPage?, verifyPagePosition?, fileName?, lang?, docId?, appearance?, … })` | браузер / Node | `{ dtbs, digest, docId, state, placement? }` — сүлжээгүй |
| `suggestPlacement(pdf, appearance)` | браузер / Node | гарын үсэггүйгээр тэмдгийн байршил + хуудасны хэмжээ (урьдчилан харах, 0.29.0+) — сүлжээгүй |
| `eid.signPdfDigest({ dtbs, fileName, signer, flow?, onBehalfOf? })` | RP backend | DTBS-д гарын үсгийн session (push эсвэл device-link) |
| `complete(state, signature)` | браузер / Node | TSA + OCSP/CRL → `{ pdf, cms, docId, outSha256, inSha256, hasPage, pageSha256, … }` |
| `eid.registerSignature(registrationFromCompleted(done, { fileName, sessionID, onBehalfOf? }))` | RP backend | `POST /pdf/signatures` — `/verify/{docID}` бүртгэл. `medium` алга бол `sessionID`-аас (phone ⇔ sessionID); зөрчил эсвэл `claimedRole`-той гарын үсэгт `onBehalfOf` алга бол `ValidationError` |

`/pades` хөтчийн bundle ~136 KB gzip (Noto Sans фонт asset-тэй, CI-д ≤ 300 KB); үндсэн entry үүнийг агуулахгүй. `/pades` (ба бүх багц) **Node ≥ 18** (CI: 18 / 20 / 22),
орчин үеийн хөтөч. Браузерийн CSP: `connect-src https://tsa.timeserver.mn https://ocsp.eidmongolia.mn
https://crl.eidmongolia.mn`. Хөтөчид гэрчилгээний `http://` AIA/CDP-г зөвхөн эдгээр хостод `https://` болгоно; үндэсний
CA-ийн CRL (`esign.gov.mn`) нь `crl.eidmongolia.mn` толин хуулбараас (бүх платформд). Шалгагч `/pades`-д
**байхгүй** — бүрэн шалгалт `@gerege-systems/eid-mongolia-sdk/validate` (`validatePdf`, §3g) эсвэл Go `pades.ValidatePDF`-д; `prepare` нь өмнөх гарын үсгийг «хөнгөн» шалгуураар (бүтэц,
CMS гарын үсэг, eID олгогч, timestamp, DSS) л шалгана.

**Зурагчийн гэрчилгээ.** `prepare` иргэний SIGN гэрчилгээг (`signingCertificateV2`) шаарддаг тул session-оос ӨМНӨ
хэрэгтэй. Үндсэн зам — **certificate-choice** (§3.1; RP-д `CERT` эрх): `validateCertificateChoice` → `signer.certificate`
+ `signer.documentNumber`, дараа нь `digestForSigner` / `deviceLinkForSigner`-ээр тэр төхөөрөмж рүү зуруулна.
`eid.person.certificates(etsi)` (`PKI_READ`; `type: "SIGN"`, `status: "VALID"`, `keyMedium: "MOBILE"` мөрийн `certValue` +
`documentNumber`) нь зөвхөн итгэмжлэгдсэн RP-д, иргэн сүүлийн 24 цагт тухайн RP-д амжилттай нэвтэрсэн үед (бусад → 403).
Session-ийг тэр `documentNumber`-ээр эхлүүлнэ — өөр төхөөрөмж зурвал `complete` `SIGNATURE_INVALID`.

### Вэб RP (браузер prepare/complete, backend session)

```ts
// ── браузер ─────────────────────────────────────────────────────────────────────────────
import { prepare, complete } from "@gerege-systems/eid-mongolia-sdk/pades";

const { certB64, documentNumber } = await api("/sign/pdf/signer");             // backend: person.certificates
const signerCert = Uint8Array.from(atob(certB64), (ch) => ch.charCodeAt(0));     // prepare нь DER Uint8Array авна
const p = await prepare(pdfBytes, {
  signerCert, verifyPage: true, fileName: "Гэрээ №12.pdf",
  claimedRole, // байгууллагаар бол getRepresentations()-ийн claimedRole ЯГ ХЭВЭЭР
});
await idb.put("pades-state", p.state);                                           // хуудас дахин ачаалагдаж болно
const s = await api("/sign/pdf/start", { dtbs: b64(p.dtbs), documentNumber, fileName: "Гэрээ №12.pdf" });
showToUser(s.vc);                                                                // эсвэл backend-ийн QR (§4)
const { signature } = await api(`/sign/pdf/${s.sessionId}/result`);              // backend poll + validateSign
const done = await complete(p.state, signature);                                 // TSA + OCSP/CRL + DSS
const { pdf, signerCert: _c, ...meta } = done;                                     // PDF backend рүү очихгүй
await api(`/sign/pdf/${s.sessionId}/register`, { ...meta, cms: b64(done.cms) });
download(done.pdf, "Гэрээ №12.pdf");
```

```ts
// ── RP backend (Node) ─────────────────────────────────────────────────────────────────────
import { registrationFromCompleted } from "@gerege-systems/eid-mongolia-sdk";

// /sign/pdf/start — sessionSecret (device-link) backend-ээс гарахгүй; s.digest-ийг session-д хадгал.
const s = await eid.signPdfDigest({
  dtbs: req.body.dtbs, fileName: req.body.fileName,
  signer: { documentNumber: req.body.documentNumber }, // эсвэл { etsi }
  onBehalfOf: "NTRMN-6235972",                         // заавал биш
});
store(s.sessionId, { digest: s.digest, fileName: req.body.fileName });
// /sign/pdf/:id/result
const r = await eid.session.waitForResult(sessionId);
const sig = eid.validator.validateSign(r, store.get(sessionId).digest, { expectedFlowType: "Notification" });
reply({ signature: sig.signatureValueB64 });
// /sign/pdf/:id/register — CA CMS-ийг өөрөө шалгана (session digest = SHA-256(signedAttrs), cert, claimedRole)
// registrationFromCompleted: CA dto-той яг ижил бие (hasPage илгээхгүй, pageSha256 зөвхөн хуудастай үед); cms base64 ч болно.
const reg = await eid.registerSignature(registrationFromCompleted(req.body, {
  fileName: store.get(sessionId).fileName, sessionID: sessionId, onBehalfOf: "NTRMN-6235972" }));
reply({ verifyUrl: reg.verifyUrl });
```

- `reg.created` — `true` 201 (шинэ), `false` 200 (ижил биеийн давталт). Өмнөх гарын үсэг CA-ийн угсарсан (горим A) бол
  `complete().priorRevisionSha256`-ийг (`sha256(doc[0 : ByteRange[2]+ByteRange[3]])`) `registrationFromCompleted`
  `priorSignatures` болгож дамжуулна; `registerSignature` 409 `PRIOR_MISMATCH`-ийн дараа өөрөө revision-оор тааруулна
  (`priorRevisionSha256`-г гараар өгвөл оролдохгүй). Хөтчөөс JSON-оор дамжуулахдаа `priorRevisionSha256`-ийг ч явуул.
- `registerSignature`-ийн алдаа: `ApiError.code` / `ForbiddenError.code` ∈ `PdfRegisterErrorCode`
  (`PDF_REGISTER_ERROR_CODES`; Go: `eid.PDFRegisterErrorCodes`) — 400 `REQUEST_INVALID` / `CMS_INVALID` /
  `SIGNATURE_INVALID` / `TIMESTAMP_INVALID`; 403 `TOKEN_ORG_MISMATCH` / `REPRESENTATION_REVOKED`; 404 `DOC_NOT_FOUND`; 409
  `SIGNER_MISMATCH` / `SIGNER_CERT_INVALID` / `TOKEN_CERT_INVALID` / `SESSION_MISMATCH` / `SESSION_NOT_COMPLETE` /
  `SESSION_FAILED` / `CLAIMED_ROLE_MISMATCH` / `DOC_ID_CONFLICT` / `REGISTRY_CONFLICT` / `PRIOR_MISMATCH`; 413
  `REQUEST_TOO_LARGE`; 429 `RATE_LIMITED`, 503 `STATE_UNAVAILABLE` (`retryable`).

**Харагдах гарын үсэг (сонголттой).** `appearance: { page?, x, y, width, height, lang?, exact? }` өгвөл гарын үсэг хуудсан дээр
харагдана (QR + нэр, `claimedRole`, «eID Mongolia-аар зурсан», огноо `YYYY-MM-DD HH:MM (+08)`); байхгүй бол үл харагдах
(өмнөхтэй байт-ижил). Координат pt-ээр, хуудасны CropBox-ийн `/Rotate`-ийн дараах (дэлгэцэнд харагдах) зүүн доод булангаас;
`page` 1-ээс (байхгүй/0 = оролтын eID verify хуудас БИШ сүүлийн хуудас — энэ prepare-ийн нэмэх ба өмнөх гарын үсгүүдийн
нэмсэн verify хуудас тооцогдохгүй (0.26.0+); тодорхой дугаар нь verify хуудас байсан ч хэвээр). Өндөр ≥ 45 pt; хуудаснаас гарах, бичвэр
багтахгүй, docId-гүй (хуудасгүй гарын үсэгтэй баримт) бол `REQUEST_INVALID`. Харагдах бүр ~+90 KB. Дүрэм: Go репогийн
`pades/APPEARANCE_SPEC.md`.

`x, y` нь **хүссэн** байрлал: тэр хэсэгт хуудасны агуулга (бичвэр, хүснэгтийн зураас, зураг, өмнөх гарын үсэг) байвал
дүрслэл чөлөөт зай руу шилжинэ — эхлээд толин тусгал багана (баруун доод → зүүн доод), дараа нь 12 pt-ээр дээш. Хуудсыг
рендерлэхгүй, content stream-ийг л уншина (Go-той хайрцаг бүрээр ижил). Үр дүн: `p.placement` —
`{ page, x, y, width, height, status }` (pt), `status`: `requested` (хүссэн газраа) | `moved` (шилжсэн) | `overlap` (чөлөөт
зай алга — хүссэн газраа, агуулга дээр) | `unscanned` (хуудсыг хязгаарт багтааж уншиж чадсангүй — хүссэн газраа). Гарын
үсэг аль ч үед хүчинтэй; `overlap` / `unscanned`-ийг хэрэглэгчид мэдэгдэх нь зүйтэй. Дүрэм: Go репогийн
`pades/PLACEMENT_SPEC.md`.

```ts
const p = await prepare(pdfBytes, { signerCert, verifyPage: true, fileName: "Гэрээ №12.pdf",
  appearance: { page: 1, x: 340, y: 36, width: 220, height: 64 } });
if (p.placement?.status === "overlap") notice("Гарын үсэг хуудасны агуулга дээр давхцаж байрлана");
```

**Иргэн байршлыг өөрөө сонгох (0.29.0+).** `suggestPlacement(pdf, appearance)` нь `prepare`-ийн байршлын алгоритмыг
(page 0 шийдэл, хуудас уншилт, чөлөөт зай хайлт) гэрчилгээ, гарын үсэг, сүлжээгүйгээр ажиллуулна:
`{ page, x, y, width, height, status, pageWidth, pageHeight, pageCount, pages: [{ width, height }] }` (pt; `pages[i]` —
хуудас бүрийн харагдах хэмжээ, геометр нь уншигдахгүй хуудас `{0, 0}`). `page, x, y, width, height, status` нь ижил PDF +
appearance-ийн `prepare().placement`-тэй ижил (гарын үсэггүй баримт дээр page 0 нь юуг ч алгасахгүй — сүүлийн хуудас).
UI хуудсыг `s` px/pt-ээр, зүүн дээд эхтэй зурвал: `left = x·s`, `top = (pageHeight − y − height)·s`; буцаахдаа
`x = left/s`, `y = pageHeight − top/s − height`, тэгээд `appearance.exact: true` — тэмдэг яг тэнд зурагдана, хэзээ ч
шилжихгүй (хуудаснаас гарвал `REQUEST_INVALID`, тайрахгүй). Хуудсыг уншсаар байгаа тул `status`: `requested` (чөлөөтэй) |
`overlap` (агуулга дээр) | `unscanned`; `moved` хэзээ ч биш. `exact` байхгүй/false бол өмнөхтэй байт-ижил. Шалгах дараалал:
`PDF_TOO_LARGE` → `PDF_INVALID` (толгой/бүтэц) → `REQUEST_INVALID` (appearance утга) → `PDF_ENCRYPTED` → `PDF_INVALID`
(гарын үсгийн уншилт) → `REQUEST_INVALID` (хуудасны тоо, хайрцаг, хуудаснаас гарах). Өмнөх гарын үсгийн шалгалт,
signer, нэр багтах эсэхийг шалгахгүй (`prepare` шалгана). Дүрэм: `PLACEMENT_SPEC.md` §6a/§6b.

```ts
const s = await suggestPlacement(pdfBytes, { x: 340, y: 36, width: 220, height: 64 }); // анхдагч байрлал
// … иргэн тэмдгийг preview дээр чирнэ → { page, x, y } (pt, зүүн доод эх) …
const p = await prepare(pdfBytes, { signerCert, verifyPage: true, fileName: "Гэрээ №12.pdf",
  appearance: { page, x, y, width: s.width, height: s.height, exact: true } });
```

**Баталгаажуулах хуудсыг эхэнд (0.30.0+).** `verifyPagePosition: "first"` — QR хуудас баримтын 1-р хуудас болно (анхдагч
`"last"` — төгсгөлд, өмнөхтэй байт-ижил; бусад утга `REQUEST_INVALID`). Хуудас нэмэгдэх үед л (гарын үсэггүй баримт,
`verifyPage: true`) нөлөөтэй. `appearance.page`, `suggestPlacement`, `placement.page` үргэлж **оролтын** PDF-ийн хуудсаар
тоологдоно — нэмэгдсэн хуудсыг тоолохгүй, тиймээс preview-ийн хуудасны дугаарыг шууд өгнө. Дүрэм: `PAGE_SPEC.md` §8a,
`PLACEMENT_SPEC.md` §1b.

```ts
const p = await prepare(pdfBytes, { signerCert, verifyPage: true, verifyPagePosition: "first", fileName: "Гэрээ №12.pdf",
  appearance: { page: 2, x: 340, y: 36, width: 220, height: 64, exact: true } }); // гаралтын 3-р хуудсан дээр
```

### Зөвхөн Node (backend бүгдийг хийнэ)

```ts
import { writeFileSync } from "node:fs";
import { registrationFromCompleted } from "@gerege-systems/eid-mongolia-sdk";
import { prepare, complete, PadesError } from "@gerege-systems/eid-mongolia-sdk/pades";

const p = await prepare(pdfBytes, { signerCert, verifyPage: true, fileName: "Гэрээ №12.pdf" });
const s = await eid.signPdfDigest({ dtbs: p.dtbs, fileName: "Гэрээ №12.pdf", signer: { documentNumber } });
showToUser(s.vc);
const r = await eid.session.waitForResult(s.sessionId);
const sig = eid.validator.validateSign(r, s.digest);
let done;
for (let i = 0; ; i++) {
  try {
    done = await complete(p.state, sig.signatureValueB64);
    break;
  } catch (e) {
    if (e instanceof PadesError && e.retryable && i < 3) continue; // TSA_UNAVAILABLE / LTV_UNAVAILABLE — ижил state+гарын үсэг
    throw e;
  }
}
await eid.registerSignature(registrationFromCompleted(done, { fileName: "Гэрээ №12.pdf", sessionID: s.sessionId }));
writeFileSync("signed.pdf", done.pdf);
```

**LTV retry (0.18.3+).** `complete` нь OCSP/CRL (DSS) цуглуулалт унавал (ж: CRL толь түр 404) ижил state, гарын үсэг,
TSA timestamp-аар өөрөө **2 удаа** дахин оролдоно (нийт 3; хүлээлт ~1 с, ~3 с + 0–25% jitter) — PIN дахин асуухгүй.
`ltvRetries` (анхдагч 2, `0` — унтраах); бүгд унавал `LTV_UNAVAILABLE`. `signal` (`AbortSignal`) нь TSA/OCSP/CRL таталт ба
хүлээлтийг тасална — `signal.reason` (анхдагч `DOMException` `AbortError`) шиднэ. Дээрх гадна давталт нь
`TSA_UNAVAILABLE` болон удаан тасалдалд л хэрэгтэй. OCSP/CRL (олгогчийн гарын үсэгтэй) нь гинжийн гэрчилгээг
**цуцалсан** гэвэл (0.21.0) тэр дор нь `LTV_UNAVAILABLE`, `cause` нь `CertificateRevokedError`, `retryable` false — дахин
оролдохгүй (өмнө нь revoked OCSP-г алгасаад CRL-ээр DSS угсардаг байв). OCSP/CRL-д мөн CertID/олгогч/шинэлэг байдлын
дүрэм (§ validate).

**OCSP/CRL-ийн дараалал (0.46.1).** `complete` нь гинжийн гэрчилгээ бүрийн цуцлалтын нотолгоог үүргээр нь авна:
гинжийн эхний гэрчилгээ (иргэн, TSA) — эхлээд OCSP (энгийн 10 с-ийн timeout, «timestamp-аас хожуу» дүрэм), дараа нь CRL
(хоёулаа хүчинтэй бол хоёулаа DSS-д); CA гэрчилгээ (бусад бүх) — эхлээд CRL, хүчинтэй CRL авсан бол тэр гэрчилгээний OCSP
responder-т хүсэлт **илгээхгүй**, хүчинтэй CRL алга бол л OCSP (10 с). Аль нь ч хүчингүй → `LTV_UNAVAILABLE` (fail-closed),
олгогчийн гарын үсэгтэй «revoked» (OCSP эсвэл CRL) → `CertificateRevokedError`. Өмнө нь CA гэрчилгээний холболт хүлээж
аваад хариулдаггүй OCSP responder гарын үсэг бүрийг ~20 с саатуулдаг байв. DSS-д CA гэрчилгээнд зөвхөн CRL орно.
`validatePdf`-ийн онлайн цуцлалт өөрчлөгдөөгүй (зөвхөн eID-ийн 04/05-ийн гэрчилгээнд, OCSP → CRL).

`PadesError.code` (тогтвортой, бүх платформд ижил): `PDF_INVALID`, `PDF_ENCRYPTED`, `PDF_LOCKED` (DocMDP P=1),
`PDF_TOO_LARGE`, `PDF_TOO_MANY_SIGNATURES`, `PDF_PRIOR_SIGNATURE_INVALID`, `PDF_FOREIGN_SIGNATURE`, `SIGNER_INVALID`,
`REQUEST_INVALID`, `SIGNATURE_INVALID` (state хэвээр — дахин зуруулж болно), `TSA_UNAVAILABLE`, `LTV_UNAVAILABLE`
(`retryable`), `SELF_VALIDATION_FAILED`, `PLACEHOLDER_OVERFLOW`, `STATE_INVALID`, `INTERNAL` (зөвхөн TS — Go-д байхгүй).
`state` нь бэлтгэсэн PDF-ийг агуулна — PDF-тэй ижил нууцлалтай хадгал. Формат нь Go SDK-тай ижил (хөтөчид `prepare`,
Go backend-д `complete` хийж болно).

0.15.0-д `eid.pdf` (`prepare`, `document`, `documentVerified`, `tokenPrepare`, `tokenFinalize`, `tokenDocument`) ба
`pdfMaxBytes` устсан (`pdfTimeoutMs` 0.19.0-д `registerSignature`-д зориулж буцаж нэмэгдсэн — доор) — PDF upload endpoint-ууд CA-д байхгүй (2026-10-14-нд устсан, 404).

**Хугацаа.** `registerSignature` (`POST /pdf/signatures` — CA CMS + TSA + LTV-г шалгадаг) 0.19.0-аас өөрийн
`pdfTimeoutMs`-тэй, анхдагч **80 с** (`DEFAULT_PDF_TIMEOUT_MS`; Go SDK `Config.PDFTimeout` / `DefaultPDFTimeout`-тэй ижил);
бусад дуудлага `timeoutMs` (анхдагч 15 с). 0.18.x-д бүртгэл ердийн 15 с-ээр тасардаг байв.

## 3e. Word → PDF хөтөч дотор — `@gerege-systems/eid-mongolia-sdk/convert`

Иргэн Word (.docx / .doc) баримт сонговол хөтөч өөрөө PDF болгоно — **файл сервер рүү ОЧИХГҮЙ** (§3d-тэй ижил зарчим).
Хувиргагч нь LibreOffice 24.8-ийн WebAssembly build (`@matbee/libreoffice-converter@2.7.2`, MPL-2.0), Web Worker-т.
Гарын үсэг **Word файлд биш, хувиргасан PDF-д** зурагдана — иргэнд тэр PDF-ийг (яг тэр байтуудыг) зурахаас ӨМНӨ заавал
харуулж, «шалгасан» гэж зөвшөөрүүл; хувиргалтад фонт, мөр, хуудас шилжиж болно (`warnings`).

```bash
npm install @gerege-systems/eid-mongolia-sdk @matbee/libreoffice-converter@2.7.2   # optional peer — зөвхөн /convert-д
npx eid-mongolia-convert-assets public/eid-convert                                 # build үед; git-д commit хийхгүй (~190 MB + .br/.gz)
```

```ts
import { wordToPdf, converterStatus, isWordFile, ConvertError } from "@gerege-systems/eid-mongolia-sdk/convert";
import { prepare } from "@gerege-systems/eid-mongolia-sdk/pades";

if (isWordFile(file)) {
  const s = await converterStatus({ assetsBase: "/eid-convert/" });   // { cached, downloadBytes } — мобайл датанд анхааруул
  const { pdf, pages, warnings } = await wordToPdf(file, {
    assetsBase: "/eid-convert/",
    signal: controller.signal,                                        // цуцлах → DOMException AbortError
    onProgress: ({ phase, percent, loaded, total }) => show(phase, percent), // download (зөвхөн эхний удаа) → init → convert
  });
  preview(pdf);                       // иргэн шалгаад зөвшөөрнө
  const p = await prepare(pdf, { signerCert, verifyPage: true, fileName: "Гэрээ.pdf" });   // §3d
}
```

| Функц | Тайлбар |
|---|---|
| `wordToPdf(file, { assetsBase, onProgress?, signal?, fileName?, verbose? })` | `{ pdf, pages, warnings }`. Нэг worker-ийг дахин ашиглана, дуудлагууд дараалалд. `verbose: true` — LibreOffice-ийн оношилгооны лог консолд (анхдагч чимээгүй; утга солигдвол worker дахин асна) |
| `converterStatus({ assetsBase })` | `{ cached, downloadBytes }` — татахаас өмнө хэмжээг хэлэх (brotli хэмжээ, кэштэй бол 0) |
| `isWordFile(file \| name)` | .docx / .doc эсэх (нэр, MIME). Агуулгыг `wordToPdf` эхний байтаар шалгана |
| `disposeConverter()` | worker-ийг зогсоож санах ойг чөлөөлнө (кэш үлдэнэ) |

**Хост дээр (заавал).**
- Хувиргах хуудас **crossOriginIsolated**: `Cross-Origin-Opener-Policy: same-origin` + `Cross-Origin-Embedder-Policy:
  require-corp` (SharedArrayBuffer). Зөвхөн тэр route-д тавьж болно — тэгвэл тэр хуудас руу **hard navigation**
  (`<a href>`, client-side router биш). Үгүй бол `wordToPdf` шууд `NOT_ISOLATED` (хүлээхгүй). COEP-ийн дор гадны
  CORP/CORS-гүй зураг, iframe ачаалагдахгүй.
- Asset-ууд **өөрийн хост** дээр (`assetsBase`): `manifest.json` — `Cache-Control: no-cache`; `<хувилбар>-<hash>/*` —
  урт кэш (`public, max-age=31536000, immutable`), `.wasm` → `application/wasm`. Эхний удаа татсаныг SDK Cache Storage-д
  хадгална (дахин татахгүй); хавтас солигдвол хуучныг устгана.
- **Шахалт.** `eid-mongolia-convert-assets` файл бүрийн хажууд `.br` (brotli 11) ба `.gz` (gzip 9) бичнэ —
  серверт `brotli_static` / `gzip_static`-ээр өг (динамик шахалт 147 MB-ийн wasm-д хэт удаан). Хэмжээ (2.7.2):

  | файл | задарсан | gzip | brotli |
  |---|---|---|---|
  | soffice.wasm | 147.4 MB | 48.5 MB | 33.8 MB |
  | soffice.data | 43.2 MB (upstream 99.7 MB) | 11.9 MB | 7.1 MB |
  | soffice.js + бусад JS | 0.5 MB | 0.1 MB | 0.1 MB |

  Нийт эхний татал ≈ 41.0 MB brotli / 60.6 MB gzip (өмнө нь 77 MB gzip). brotli 11 нь soffice.wasm-д удаан (M4 Pro
  дээр ~4 мин) — build-ийг хурдасгах бол `EID_CONVERT_BROTLI_QUALITY=9` (wasm 39.2 MB, ~9 с). nginx (ngx_brotli модуль):

  ```nginx
  location /eid-convert/ {
      brotli_static on;          # <файл>.br, Accept-Encoding: br үед
      gzip_static   on;          # <файл>.gz, бусад үед
      types { application/wasm wasm; application/octet-stream data; text/javascript js; application/json json; }
      add_header Cache-Control "public, max-age=31536000, immutable";   # + доорх worker CSP (*.js)
      location = /eid-convert/manifest.json { add_header Cache-Control "no-cache"; }
  }
  ```

  SDK задарсан байтыг тоолж (`onProgress`-ийн `loaded`/`total`) manifest-ийн `bytes`-тэй тулгадаг тул сервер аль
  шахалтаар ч өгсөн progress зөв. Safari brotli-г зөвхөн HTTPS-ээр хүсдэг.
- **soffice.data-г багасгасан** (99.7 → 43.2 MB): Writer → PDF-д хэрэггүй фонт (араб, еврей, армян, гүрж,
  Libertine…), Calc/Impress/Draw/Math-ийн UI тохиргоо, дүрсний сан, gallery хасагдана; NotoSans/NotoSerif (Ө Ү-ийн
  орлуулагч) ба бүх `registry/*.xcd` (OMML томьёо) үлдэнэ. upstream `soffice.data` / `soffice.js`-ийн sha256 таарахгүй бол
  хуулалт унана. 4 баримт дээр (хүснэгт, зураг, диаграм, томьёо, 11 фонтоор кирилл) PDF пиксел-ижил.
  **Upstream хувилбар шинэчлэхэд** (`@matbee/libreoffice-converter` 2.7.2 → …): `DATA_TRIM`-ийн sha256 ба хасах жагсаалтыг
  шинэ build дээр дахин гаргаж `npm run test:convert-e2e`-ээр (Chromium + WebKit) батал — хүснэгт, Ө Ү, томьёо.
- Worker-ийн скриптүүдэд (`<assetsBase><хувилбар>/*.js`) **тусдаа CSP**: `default-src 'self'; script-src 'self'
  'wasm-unsafe-eval' 'unsafe-eval'` (Emscripten-д `eval` хэрэгтэй — зөвхөн worker-т). Хуудасны хатуу CSP (nonce +
  `'strict-dynamic'`) хэвээр байна; хуудсанд `connect-src 'self'` хангалттай.
- Консол: LibreOffice хувиргалт бүрд «warn:vcl…», «[LOK C++] …» гэх мэт оношилгооны мөр (алдаа биш) хэвлэдэг.
  `eid-mongolia-convert-assets` (≥ 0.18.2) upstream worker-ийг (`@matbee/libreoffice-converter@2.7.2`-ийн sha256-аар
  баталгаажсан үед л) patch хийж эдгээрийг `verbose: true`-гүй бол гаргахгүй; `manifest.json`-д `"patched": true`. Hash
  таарахгүй бол patch-гүй хуулж анхааруулна — хувиргалт ажиллана, лог л гарна. SDK шинэчилсний дараа asset-ийг дахин
  хуул (`rev` солигдож worker-ийн immutable кэш шинэчлэгдэнэ; soffice.js өөрчлөгдөөгүй бол soffice.wasm/.data дахин
  татагдахгүй).
- Удаан CPU (0.21.0): upstream `soffice.js`-ийн `pthreadPoolSize=4` нь удаан компьютер дээр баримт ачаалахад
  гацдаг (deadlock) тул `eid-mongolia-convert-assets` үүнийг 8 болгоно (`manifest.json`-д `"pthreadPoolSize": 8`;
  зөвхөн JS). `soffice.js`-ийн sha256 мэдэгдэж буй 2.7.2-тэй таарахгүй бол хуулалт унана — asset-ийг дахин хуул.
- Эхний хувиргалтын ~80 с удаашрал (≥ 0.44.1; 0.44.0-д ороогүй): upstream glue LibreOffice-ийн `main()`-ийг LibreOfficeKit-ийн init-тэй
  зэрэг эхлүүлдэг тул pool 8-тай ч хүйтэн асаалтын нэг хэсэгт эхний хувиргалт (эсвэл init) ~80 с удааширдаг байсан.
  `eid-mongolia-convert-assets` одоо `soffice.js`-д `main()`-ийг эхлүүлэхгүй болгоно (`shouldRunNow=false` —
  `Module.noInitialRun`-тай ижил; `manifest.json`-д `"noInitialRun": true`; зөвхөн JS; PDF-ийн текст, байрлал, растер ижил). Pool 8
  хэвээр — `main()`-гүй ч pool 4 нь ≤ 2 цөмтэй төхөөрөмж дээр хадгалах үед гацдаг. Upstream:
  [issue #19](https://github.com/matbeedotcom/libreoffice-document-converter/issues/19) (PR #20, #21) — хоёулаа орсон
  release гармагц хоёр patch хасагдана. SDK шинэчилсний дараа asset-ийг дахин хуул (хавтасны нэр, `rev` солигдоно;
  `soffice.wasm` / `.data`-ийн агуулга өөрчлөгдөөгүй ч шинэ хавтсаас нэг удаа дахин татагдана).
- MPL-2.0: `<хувилбар>/NOTICE.txt` (эх код, лицензийн холбоос) asset-уудтай хамт үйлчилгээнд байна — хэрэглэгчийн
  нүүрэнд (тусламж/лиценз хэсэгт) LibreOffice-ийг дурд.

`ConvertError.code`: `UNSUPPORTED_ENVIRONMENT`, `NOT_ISOLATED`, `UNSUPPORTED_FILE`, `INPUT_TOO_LARGE` (хоосон эсвэл > 50 MiB),
`ASSETS_UNAVAILABLE` (`retryable`), `CONVERT_FAILED` (эвдэрсэн / нууц үгтэй баримт). `warnings[].code`:
`FONT_SUBSTITUTED` (`fonts` — хувиргагчид байхгүй, хэмжээ-нийцтэй орлуулагчгүй фонт; Times New Roman / Arial /
Calibri / Cambria / Courier New-ийн Liberation / Carlito / Caladea орлуулагч анхааруулахгүй), `FONT_FALLBACK` (`fonts` —
зарим тэмдэгтийг өөр фонтоор, жишээ нь Caladea-д кирилл байхгүй тул Noto), `PDF_NEAR_LIMIT` / `PDF_TOO_LARGE` (`bytes`,
`limit` — §3d `prepare`-ийн 10 223 616 байт). Фонтын анхааруулга .docx-д л (heuristic); .doc-д үгүй.

Шалгасан: Chromium ба WebKit (Playwright, `npm run test:convert-e2e`) — .docx ба .doc → PDF → `prepare`, кэштэй дахин
ажиллуулахад татахгүй, цуцлалт, COEP-гүй хуудас. Мобайл хөтөчид 147 MB WASM санах ой их шаардана — сул утсанд унаж
болзошгүй.

## 3f. Гарын үсэгтэй файлыг имэйлээр — устсан (0.53.0)

`eid.share()`, `eid.shareInfo()`, `ShareError` 0.53.0-д хасагдсан: CA-ийн `POST /share` үйлчилгээ 2026-12-08-нд устсан (404).

## 3g. Гарын үсэгтэй PDF шалгах — `@gerege-systems/eid-mongolia-sdk/validate` (0.20.0)

PDF-ийг **хөтөч эсвэл Node дотор** шалгана — файл хаашаа ч илгээгдэхгүй. Go SDK `pades.ValidatePDF`-тэй ижил дүрэм,
ижил JSON тайлан (snake_case); conformance багц нь гурвууланд нэг.

```ts
import { validatePdf, ValidatePdfError } from "@gerege-systems/eid-mongolia-sdk/validate";

try {
  const rep = await validatePdf(new Uint8Array(await file.arrayBuffer())); // анхдагч: үндэсний Root CA, онлайн цуцлалт
  rep.indication; // "valid" | "invalid" | "indeterminate"
  for (const s of rep.signatures) {
    s.signer_name; s.signing_time; s.signature_level; s.certificate_level; s.problems; s.visible; s.key_medium;
  }
} catch (e) {
  if (e instanceof ValidatePdfError) e.code; // PDF_NO_SIGNATURE | PDF_INVALID | PDF_ENCRYPTED | PDF_TOO_LARGE | PDF_TOO_MANY_SIGNATURES | UNSUPPORTED_ENVIRONMENT | REQUEST_INVALID (roots/intermediates/issuers)
}
```

- Алдааны кодууд (0.20.1): `PDF_ENCRYPTED` — `/Encrypt`-тэй баримт (RC4, AES-128, AES-256; хоосон хэрэглэгчийн нууц үгтэй
  ч) шалгагдахгүй: «Шифрлэгдсэн PDF-ийг шалгах боломжгүй — нууцлалыг арилгаад дахин оролдоно уу» (Go `pades.ValidatePDF`,
  CA ижил). `UNSUPPORTED_ENVIRONMENT` — `crypto.subtle` алга (http хуудас — secure context биш, эсвэл хуучин хөтөч):
  https хуудас эсвэл шинэ хөтөч шаардлагатай (өмнө нь `PDF_INVALID`).

- Шалгалт: ByteRange (завсар нь яг `/Contents`) ба messageDigest, CMS гарын үсэг (WebCrypto), signingCertificateV2,
  гинж (үндэсний 01 → 02/03 → 04/05), KU/EKU, хугацаа (цагийн тэмдгийн цагт), RFC 3161 токен, гарын үсгийн ДАРААХ revision
  (eID-ийн гарын үсэг/LTV-ээс өөр бүх өөрчлөлт → `modified_after_signing`), харагдах гарын үсэг (APPEARANCE_SPEC §5), `ltv`,
  `certificate_level` (qcStatements: QUALIFIED/QSCD, бусад ADVANCED).
- Цуцлалт (eID-ийн 04/05-аас гарсан гэрчилгээнд): онлайн — AIA OCSP (`unknown` хариу = хариугүй), эс бөгөөс CDP CRL (`fetch` + AbortSignal; хөтөчид
  `http://ocsp.|crl.eidmongolia.mn` → https, CORS `*`); хариугүй эсвэл `offline: true` бол баримтын DSS. Аль нь ч үгүй →
  `revocation_unavailable`. Сүлжээгээр зөвхөн гэрчилгээний serial (OCSP хүсэлт) явна.
- Цуцлалтын нотолгооны дүрэм (0.21.0, Go v0.7.2-тэй ижил, golden validate v4): OCSP нь ЭНЭ гэрчилгээнийх (CertID =
  гинжийн олгогчийн нэр/түлхүүрийн hash + serial), CRL нь олгогчийнх (нэр, AKI, гарын үсэг). «good» нь шалгах цагт
  шинэлэг байх ёстой: thisUpdate ирээдүйд биш (5 мин хүлцэл), nextUpdate өнгөрөөгүй, thisUpdate ≤ 24 цагийн өмнө эсвэл
  thisUpdate…nextUpdate нь шалгах цагийг хамарна (шалгах цаг = итгэмжлэгдсэн цагийн тэмдгийн цаг, эс бөгөөс `time`/одоо).
  Эс бөгөөс тооцохгүй → `revocation_unavailable`. Олгогчийн гарын үсэгтэй «revoked» (OCSP эсвэл CRL, онлайн эсвэл DSS)
  нь «good»-ийг үргэлж давна. **Өмнө `valid` байсан зарим баримт одоо `indeterminate` эсвэл `invalid`.**
- CRL-ийн хүрээ, OCSP responder, TSA (validate корпус v16, Go v0.33.0): CRL нь гэрчилгээг хамрах ёстой (RFC 5280 §6.3.3) —
  олгогч `cRLSign`-тэй; Issuing Distribution Point-ийн `onlyContainsUserCerts`/`onlyContainsCACerts` гэрчилгээний төрөлтэй
  таарч, distributionPoint нэр нь гэрчилгээний CDP-тэй таарна; indirect CRL ба үл мэдэх critical (CRL эсвэл мөрийн)
  өргөтгөл → тооцохгүй; delta CRL, `onlySomeReasons`, гэрчилгээний CDP-ийн reasons-аар хязгаарлагдсан DP → зөвхөн «revoked»
  нотолгоо, хэзээ ч «good» биш. OCSP хариуг олгогч өөрөө эсвэл түүний delegated responder зурна: тэр CA-ийн гаргасан,
  `id-kp-OCSPSigning`, `id-pkix-ocsp-nocheck`-тэй (RFC 6960-аас хатуу: nocheck-гүй responder-ийг ашиглахгүй; өөр нотолгоо
  алга бол `revocation_unavailable`), хариуны producedAt-д хүчинтэй. Цагийн тэмдгийн TSA-ийн гэрчилгээг ижил эх сурвалжаас
  (онлайн → DSS, genTime-д, ямар ч олгогч) шалгана: genTime-аас ХОЙШ `affiliationChanged`/`superseded`/
  `cessationOfOperation`-оор цуцлагдсан → цагийн тэмдэг итгэмжлэгдсэн хэвээр (RFC 3161 §4 — ажлаас гарсан TSA);
  genTime-д/өмнө, эсвэл `keyCompromise`/`cACompromise`/unspecified/шалтгаангүй → итгэхгүй (`timestamp_invalid`, одоогийн
  цагаар шалгана); тогтоогдоогүй → `revocation_unavailable`. `/Length`, `/Filter`, `/DecodeParms` нь object stream руу
  заасан, `/Filter`/`/DecodeParms`-д лавлагаатай, decode predictor-тэй эсвэл шууд бус `/Length` объект нь 4 KiB-аас том DSS
  stream-ийг уншихгүй (нотолгоо алга); `prepare` ийм тамганы дардсын stream-ийг уншигдахгүй гэж үзнэ (`PDF_INVALID`).
- Итгэлгүй PDF: задлахын өмнө массив/толийн давхарлалт > 256 → `PDF_INVALID` (`prepare` ч мөн; `complete` —
  `STATE_INVALID`). Хамгаалалтын нэг давхарга л — хэмжээ (≤ 10 MiB) ба хугацааг хязгаарла.
- **Хатууруулалтын хязгаар (validate корпус v14).** Задлахын өмнө: xref хэсэг ≤ 128 (trailer + xref stream), xref stream-ийн
  `/W` элемент бүр 0…8 байт, нийлбэр > 0, `/Index`-ийн start + count ≤ 2^21, бүх xref stream-ийн мөр ≤ 2^21, xref/object
  stream ганц шүүлтүүртэй, задалсан xref + object stream нийт ≤ 32 MiB, object stream-ийн гишүүн хайлтын ажил — корпус
  v16-аас: Σ хос² ≤ 2^25, Σ (гишүүн бүрд хүрэх задалсан байт + 32 × шахсан байт) ≤ 2^33, Σ хос × max(задалсан, шахсан урт)
  ≤ 2^30 (ганц object stream ≤ 5 792 гишүүн), xref-ийн заасан `/Type /ObjStm` stream `/Extends`-гүй; ямар ч stream-ийн
  `/DecodeParms` `/Columns` шууд бүхэл 1…2^20 (xref stream 1…64), `/Predictor`, `/Columns`, `/DecodeParms` массивын
  элементэд лавлагаагүй → эс бөгөөс `PDF_INVALID`. Гарын үсэг бүрд: CMS-д (ба цагийн тэмдгийн токенд) ≤ 32
  гэрчилгээ, RSA модуль ≤ 8192 бит, илтгэгч ≤ 2^32−1, гэрчилгээ/TSTInfo-ийн serial ≤ 160 бит → эс бөгөөс
  `malformed_signature` (цагийн тэмдэг → `timestamp_invalid`). DSS: массив бүрд ≤ 64 мөр, тус бүр ≤ 1 MiB, нийт тайлсан
  ≤ 8 MiB, нэг массивт хоёр удаа заасан stream-ийг нэг удаа; OCSP/CRL бүрийг нэг шалгалтад нэг удаа задалж шалгана.
  SignerInfo-ийн SHA-1/MD5 гарын үсгийн алгоритм (жишээ нь `sha1WithRSAEncryption`) → digest SHA-256 байсан ч
  `weak_algorithm`. Гарын үсэг зурсан revision-ий объект хожмын revision-оор л гүйцдэг бол (shadow attack) →
  `modified_after_signing`; хожмын гарын үсэг өөрөө бүрэн бүтэн бол л «зөвхөн гарын үсгийн өргөтгөл» (дардасны `/Name`-ийг
  гэрчилгээний нэртэй харьцуулахгүй — eID desktop клиент тэнд порталын кирилл нэр бичдэг, `signerName` дурын нэр өгч болно;
  `signer_name` үргэлж гэрчилгээнээс); гарын үсгийн дараа өөрчлөгдсөн баримтад `platform_attested` хэзээ ч үгүй.
  Go `pades.ValidatePDF`-тэй ижил (golden validate v16). Зөвхөн TS: 128 байтаас урт эсвэл arc нь 63 битээс их OID задрахгүй
  (өмнө нь квадрат хугацаатай байв); гэрчилгээ/CRL/OCSP-ийн RSA-PSS гарын үсэгт SHA-256/384/512, ижил MGF1 hash, salt = hash-ийн
  урт заавал (Go `crypto/x509` шиг); PDF уншигч object stream-ийг нэг удаа индекслэж, `/Prev` гинжийг 128 хэсгээр, xref stream-ийн
  мөрийг max(`/Size`, 2^21)-ээр, задлалтыг баримтад 256 MiB-ээр хязгаарлана. Задлах үе шатны алдаа бүр `PDF_INVALID`; санах ой
  дууссан `RangeError` дамжина — тайлан болгохгүй.
- Options: `roots`, `intermediates`, `issuers` (DER, тест), `time`, `offline`, `fetch`, `signal`.
- `key_medium` — гэрчилгээнээс л: qcStatements-тэй иргэний SIGN → `phone`, бусад `unknown`. eID-ийн
  бүртгэлээс л тогтоогддог `token`, мөн eID-ийн олгосон байгууллагын тамганы `server_software` / `server_hsm` (түлхүүр сервер
  талд; QSCD гэсэн мэдэгдэл биш) локал тайланд гарахгүй — төрөл (`SignatureReport["key_medium"]`, 0.45.0) таван утгатай. `session_id`, `doc_id`, `on_behalf_of_*` локал тайланд байхгүй.
- Хөтчийн bundle (минифай): ~253 KB, gzip ~137 KB (`npm run size:validate`, хязгаар 300 KB).

## 3h. «Миний QR» — биечлэн шалгах (`eid.qr`, 0.37.0)

Иргэн eID апп дээрээ «Миний QR»-ийг харуулна (`EIDMN-QR1:<token>`, 120 с, нэг удаагийн). RP (касс, POS, апп) скан хийнэ →
иргэн утсан дээрээ «Та <RP>-д «Миний мэдээлэл» хэсгийн бүх мэдээллийг хуваалцах гэж байна» гэсэн өгүүлбэрийг PIN2-оор
(QUALIFIED гарын үсгийн түлхүүр) зөвшөөрнө → RP иргэний **өөрийн** гарын үсэгтэй (PS256 JWS, `x5c` = [SIGN гэрчилгээ,
олгогч CA]) «Миний мэдээлэл»-ийг (апп дээр хадгалсан түлхүүр/утга яг тэр хэвээр, нүүрний JPEG зураг) авна. RP-д зөвхөн
`QR_PRESENT` эрх. CA өгөгдлийг DB-д хадгалахгүй — RP-ийн анхны амжилттай уншилтаар устгана.

```ts
import { QrError, QrTokenInvalidError, SessionFailedError } from "@gerege-systems/eid-mongolia-sdk";

const s = await eid.qr.start({ qr: scanned, nonce: orderId }); // nonce өгөөгүй бол base64url(16 байт); VC алга
// s ({ sessionId, nonce })-ийг JSON-оор хадгалж болно — result/check-д nonce, session-ийг тулгана.
try {
  const p = await eid.qr.result(s); // эсвэл polling UI: await eid.qr.check(s) → { complete: false } | { complete: true, result }
  p.data;          // { birth_date: "1990-01-01", given_name: "Бат", … } — payload-ийн дарааллаар, түлхүүр verbatim
  p.source;        // "dan" | "passport" | "citizenid" | "gsign" | "guardian" | "unknown" | …
  p.photo;         // Uint8Array (JPEG) | undefined
  p.signer;        // { certificate, etsi: "PNOMN-…", givenName, surname, commonName } — гэрчилгээнээс
  p.signedAt;      // Date (iat)
  p.sha256;        // hex SHA-256(signingInput) = CA-ийн аудитын qrsha (маргаанд тулгах)
} catch (e) {
  if (e instanceof QrTokenInvalidError) {/* start: 404 — шинэ QR гаргуул */}
  else if (e instanceof SessionFailedError) {/* USER_REFUSED, TIMEOUT … */}
  else if (e instanceof QrError && e.code === "QR_PRESENTATION_GONE") {/* аль хэдийн уншигдсан / хугацаа дууссан — шинэ QR */}
  else if (e instanceof QrError && e.code === "QR_REVOCATION_UNKNOWN") {/* OCSP хариугүй — түр, дахин verify */}
  else if (e instanceof QrError) {/* QR_* шалгалт унасан — ИТГЭХГҮЙ */}
  else throw e;
}
```

Шалгалт (`verifyQrPresentation(jws, expect, trust)`; Go / .NET SDK-тэй ижил, `test/fixtures/myqr_vectors.json`):
хэлбэр (≤ 512 KiB, 3 сегмент) → header яг `alg` PS256 / `typ` `eidmn-myqr+jwt` / `x5c` 2 гэрчилгээ (`QR_HEADER_INVALID`)
→ гинж: x5c[1] ∪ `trust.intermediatesPem` → `trust.trustAnchorsPem` (анхдагч `NATIONAL_ROOT_CA_PEM`), цаг ± 60 с, CA биш,
KeyUsage contentCommitment, QUALIFIED (qcStatements), issuer allowlist (анхдагч `CITIZEN_ISSUING_CA_SKI`), RSA ≥ 2048
(`QR_CHAIN_INVALID`; x5c[1] хэзээ ч anchor биш) → цуцлалт `trust.revocation` (алга бол SDK-ийн OCSP; `revocationMode`
анхдагч hard-fail: `QR_CERT_REVOKED` / `QR_REVOCATION_UNKNOWN`) → PS256 (salt 32) хүлээн авсан байтаар
(`QR_SIGNATURE_INVALID`) → claim: `iss` = `https://ca.eidmongolia.mn`, `sub` = гэрчилгээний serialNumber, `statement` нь
`rp_name`-ээс угсарсантай яг тэнцүү (`QR_CLAIMS_INVALID`), `aud` = RP UUID (том/жижиг үсэг ялгахгүй,
`QR_AUDIENCE_MISMATCH`), `sid` (`QR_SESSION_MISMATCH`), `nonce` (`QR_NONCE_MISMATCH`), `0 < exp − iat ≤ 300`,
`iat ≤ одоо+60` (`QR_NOT_YET_VALID`), `одоо < exp+60` (`QR_EXPIRED`) → өгөгдөл: `source` `^[a-z0-9_-]{1,32}$`, `fields`
≤ 128 түлхүүр (1–64 тэмдэгт, удирдлагын тэмдэгтгүй), утга string ≤ 2048 байт, `photo` хатуу base64 JPEG ≤ 150 KiB,
өөр гишүүнгүй (`QR_DATA_INVALID`). `trust` = `ClientConfig.trust` (`allowUntrusted`, `checkKeyUsage: false` энд
үйлчлэхгүй).

`result`-ийн `maxWaitMs` дуусахад иргэн хариулаагүй бол `QrError` `QR_PENDING` (дахин дуудаж болно). CA-ийн код
(`ApiError` / `ForbiddenError`-ийн `code`): 400 `REQUEST_INVALID` (nonce 16–128 байт ASCII 0x21–0x7E), 403
`PERMISSION_DENIED` / `RP_REQUIRED`, 404 `QR_TOKEN_INVALID`, 409 `NO_SIGNING_CERTIFICATE`, 429 `RATE_LIMITED`; `GET /session`-ийн
410 → `QrError` `QR_PRESENTATION_GONE` (presentation нэг л удаа өгөгдөнө). `qr.issuer` тохиргоо — тест орчинд л.

## 3i. Байгууллагын цахим тамга (e-Seal) — `eid.seal`, `sealPdf` (0.42.0)

Байгууллагын нэрийн өмнөөс **хүнгүй, автомат** систем баримт тамгална (нэхэмжлэх, тодорхойлолт, хуулга): түлхүүр eID-ийн
серверт, иргэн/PIN/апп оролцохгүй, хариу шууд (session-гүй). RP-д тухайн байгууллагын **`SEAL:<orgEtsi>`** эрх хэрэгтэй —
эрхийг **байгууллага өөрөө зөвшөөрнө** (доорх «Тамганы эрх, түлхүүр, хүчинтэй хугацаа»); эрхгүй бол `ForbiddenError` 403.
Иргэн байгууллагын нэрийн өмнөөс зурах бол §3a (тамга биш). Зөвхөн backend (RP secret).

```ts
import { sealPdf, PadesError } from "@gerege-systems/eid-mongolia-sdk/pades";

const done = await sealPdf(eid.seal, "NTRMN-6235972", pdfBytes, { reason: "Нэхэмжлэх" });
writeFileSync("sealed.pdf", done.pdf); // PAdES-BASELINE-LT, байгууллагын тамгатай
```

- Урсгал: `eid.seal.getCertificate(org)` (`GET /seal/certificate/{orgEtsi}`) → `prepare` (signerCert = тамганы cert) →
  32 байт DTBS-ийг `eid.seal.seal(org, dtbs, "SHA-256")` (`POST /seal/{orgEtsi}`, `{digest, hashType}`) → `complete`.
  PDF eID руу очихгүй.
- **RFC 3161 timestamp заавал** (eID TSA, `complete.tsaUrl`): TSA хүрэхгүй бол `TSA_UNAVAILABLE`, цагийн тэмдэггүй файл
  буцаахгүй; OCSP/CRL + DSS → B-LT. Баталгаажуулалтын хуудас нэмэхгүй; `/verify/{docId}`-д
  тамганы бүртгэл — доорх «Тамгыг CA-д бүртгэх».
- Шалгагч (`validatePdf`) энэ гарын үсгийг `certificate.usage: "seal"` гэж ангилна — хэрэглэгчид
  «Байгууллагын тамга» гэж харуулна уу.
- **Харагдах тамганы дардас — `sealPdf`-ийн анхдагч ӨӨРЧЛӨГДСӨН** (APPEARANCE_SPEC.md §6.4, Go `SealPDF`-тэй ижил):
  `sealPdf` анхдагчаар дардас ХАРАГДАНА — баримтын сүүлийн (eID verify биш) хуудасны баруун доод буланд 220 × 64 pt
  (`x = хуудасны өргөн − 256`, `y = 36`; жижиг хуудсанд `w = min(220, pw − 8)`, `h = min(64, ph − 8)`-аар багтаана),
  агуулгатай давхцвал чөлөөт байрлал руу (PLACEMENT_SPEC.md); эцсийн байршил `result.placement`-д. Дардас хуудсанд
  багтахгүй эсвэл гаралт хэмжээний хязгаараас хэтэрвэл үл харагдах тамга (`placement` байхгүй). Өөрөө байрлуулах бол
  `appearance: { x, y, width, height, page?, lang?, exact? }` (буруу/багтахгүй бол `REQUEST_INVALID`, хэт том бол
  `PDF_TOO_LARGE`). **`invisible: true` — өмнөх `sealPdf`-тэй байт-ижил үл харагдах тамга.** `prepare`-ийг шууд дуудахад:
  `prepare(pdf, { signerCert: <тамганы cert>, appearance })` → `eid.seal.seal` → `complete`. Хувилбарыг ЗӨВХӨН гэрчилгээ сонгоно (§6.1: CA биш, KeyUsage-д nonRepudiation байгаа ба
  digitalSignature үгүй, EKU зорилго үгүй — extendedKeyUsage байхгүй эсвэл хоосон): e-Seal cert → QR/холбоос/үүрэггүй дардас (нэр, «eID Mongolia-аар тамгалсан» /
  "Sealed with eID Mongolia", огноо), `docId` шаардахгүй, 45 pt-ийн доод өндөр үгүй (220 × 64 pt-д f = 11); бусад cert →
  иргэний дардас (өөрчлөгдөөгүй). Байршил, `suggestPlacement` нь иргэнийхтэй ижил. `validatePdf` (энэ хувилбараас) дардсыг
  гэрчилгээгээр нь дахин үүсгэж тулгана — гэрчилгээ/дардас зөрвөл өмнөх гарын үсгүүд `modified_after_signing`. **Анхаар:**
  §6.3-ийг хэрэгжүүлээгүй шалгагч (энэ SDK-ийн өмнөх хувилбарууд) тамганы
  дардастай revision-ийг өмнөх гарын үсгийн өөрчлөлт гэж үзнэ — RP-ийн шалгагч §6.3-ийг дэмжихгүй бол харагдах тамга
  бүү гарга (`invisible: true`).
- **QR-тэй тамганы дардас (APPEARANCE_SPEC.md §6.5, golden v13) — зөвхөн шалгагчид.** Энэ хувилбараас `validatePdf`
  QR-тэй тамганы дардсыг ч хүлээн авна: e-Seal гэрчилгээний form stream `/EIDVerify`-ээр эхэлбэл иргэний дардастай
  ижил бүтэц (QR, `/EIDVerify` BDC, URL-ийн rev/docId шалгалт) «eID Mongolia-аар тамгалсан» label-тай, үүргийн мөргүй
  дардсаар дахин үүсгэж тулгана; эхлэхгүй бол QR-гүй дардсаар. Тэмдэг (marker) хувилбарыг шийднэ — нөгөөгөөр дахин
  оролдохгүй, зөрвөл өмнөх гарын үсгүүд `modified_after_signing`. **Бичигчид анхдагчаар QR-гүй дардсаа гаргана** (`sealPdf`-ийн
  анхдагч гаралт 0.48.x-тэй байт-ижил; `prepare` QR-гүй хэвээр); QR-тэй дардас — `sealPdf({qr: true})`, тамганы бүртгэлтэй
  хамт (доор). QR-гүй дардас үүрд хүчинтэй.
- **`prepare`-ийн docId (APPEARANCE_SPEC.md §6.6):** гарын үсэгтэй баримтад verify хуудасны холбоос байхгүй бол шалгасан
  **e-Seal** гарын үсгийн хамгийн эрт зурсан `/EIDVerify` дардсын docId-г авна (маркерын rev = тэр гарын үсгийн
  дараалал, `/V` шууд бус, гарын үсэг бүрт ганц widget, `/Filter` байхгүй эсвэл шууд `null`); иргэний дардас хэзээ ч эх
  болохгүй. Олдсон docId-оос өөр `docId` өгвөл `REQUEST_INVALID` — **үл харагдах гарын үсэгт ч** (зан төлөвийн өөрчлөлт:
  QR-тэй тамгатай, verify хуудасгүй баримтад үл харагдах гарын үсэг өмнө нь `opts.docId` эсвэл ""-г авдаг байсан, одоо
  тамганы docId-г авна). Юу ч олдохгүй бол `opts.docId`, эс бөгөөс "" — гарын үсэгтэй баримтад санамсаргүй docId үүсгэхгүй
  (QR зурах дардас тэгвэл `REQUEST_INVALID`, өмнөхтэй ижил). Тамганы дардасны уншилт эвдэрсэн бол `PDF_INVALID`.
  `sealPdf`-ийн буцаах `docId` (гаралтын байт биш) ийм баримтад өмнөх QR-тэй тамганы docId болно.
- `eid.seal.seal` хариуг шалгана: гарын үсэг хариуны гэрчилгээгээр digest дээр таарч, гэрчилгээ e-Seal профайл
  (`isSealCertificate`: KeyUsage = зөвхөн nonRepudiation, EKU зорилго үгүй — extendedKeyUsage байхгүй эсвэл хоосон) байх ёстой — эс бөгөөс `ValidationError`.
  `hashAlgorithm`: `SHA-256` (анхдагч) | `SHA-384` | `SHA-512`.
- Алдаа: `PadesError` `SIGNER_INVALID` (cert e-Seal биш, эсвэл тамгалах хооронд cert солигдсон — дахин оролд),
  `SIGNATURE_INVALID`, `TSA_UNAVAILABLE` / `LTV_UNAVAILABLE` (`retryable`); RP-API-ийн алдаа хэвээр: **429
  `RATE_LIMITED`** → `ApiError` (`retryable`, `retryAfterMs`-ийн дараа дахин; RP-д минутад 300 тамгалалт), 404 —
  байгууллага олдсонгүй, **409** — code бүр өөрийн алдааны ангитай (доорх хүснэгт, 0.45.0), **503
  `SEAL_SERVICE_DISABLED`** → `SealServiceDisabledError` (доорх «Үйлчилгээ унтраалттай»).
- `eid.seal.getCertificate(org)` нь байгууллагын **одоогийн (олгогдсон, идэвхтэй)** тамганы гэрчилгээг буцаана — шинээр
  олгохгүй; олгогдоогүй / цуцлагдсан / хугацааны гадна бол **409** (`SealNotIssuedError` | `SealCertRevokedError` |
  `SealCertExpiredError` | `SealCertNotYetValidError`) — 200-аар хүчингүй гэрчилгээ буцаахгүй. Go: `pades.SealPDF`; .NET:
  `EidPades.SealAsync`.

### Тамгыг CA-д бүртгэх — `eid.seal.registerSealedPdf`, QR-тэй дардас (Unreleased, CA V158)

```ts
const done = await sealPdf(eid.seal, org, pdfBytes, { qr: true, fileName: "Нэхэмжлэх.pdf" });
// done.pdf — QR-тэй дардас (/verify/<docId>/<revIndex>); done.sealRegistration — бүртгэлийн бэлэн бие
const reg = await eid.seal.registerSealedPdf(org, done.sealRegistration!);
// reg.verifyUrl — https://ca.eidmongolia.mn/verify/<docID>; reg.created: 201 true, ижил биеийн давталт 200 false
```

- `POST /seal/{orgEtsi}/registrations` (`SEAL:<orgEtsi>`): тамгыг `/verify/{docID}`-д байгууллагын мөрөөр (хүний нэр үгүй)
  харуулна — иргэний `eid.sign.registerSignature`-ийн тамганы хувилбар. Бие (`SealRegisterInput`, `SEAL_REGISTER_FIELDS`):
  `docID, revIndex, cms, fileName?, inSha256, sigRevSha256, outSha256, priorCmsSha256?, priorRevisionSha256?` — `medium`,
  `sessionID`, `onBehalfOf`, `signerEtsi`, `pageSha256` **үгүй**. `buildSealRegisterBody` CA-ийн хэлбэрийн дүрмийг сүлжээгүй
  шалгана (`ValidationError`). Нөхцөл: тамгыг **ЭНЭ RP** хүссэн, тамгалснаас **7 хоногийн дотор**, RP-д 10 минутад 600.
- `qr: true` — QR-тэй дардас (APPEARANCE_SPEC §6.5); тамгалахдаа `eid.seal.sealForDocument`-оор `{docId, revIndex}`-ийг
  нөөцөлнө (`PadesSealer.sealForDocument`). QR бүртгэлийг амладаг — заавал бүртгэ. Анхдагч — QR-гүй дардас, өмнөхтэй
  байт-ижил; түүнийг ч бүртгэж болно. `docId` — гарын үсэгтэй, verify хуудас / QR-тэй тамгагүй баримтад заавал (эс бөгөөс
  `sealRegistration` байхгүй; QR бол `REQUEST_INVALID`). `pades.sealRegistration(done, { fileName })` — гараар бөглөх.
- 409 `PRIOR_MISMATCH` бол `priorSignatures`-ээр иргэний бүртгэлтэй ижил хослолоор өөрөө дахин оролдоно.

| Код (`SEAL_REGISTER_ERROR_CODES`) | HTTP | Утга |
|---|---|---|
| `REQUEST_INVALID` / `CMS_INVALID` / `SIGNATURE_INVALID` / `TIMESTAMP_INVALID` | 400 | хэлбэр / CMS профайл / гарын үсэг / TST (тамгалсан цагаас −5 мин…+1 цаг) |
| `REQUEST_TOO_LARGE` | 413 | бие > 64 KiB |
| `SEAL_NOT_FOUND` | 409 | энэ RP-ийн тамгалалт олдсонгүй эсвэл 7 хоног өнгөрсөн |
| `SEAL_DOC_MISMATCH` | 409 | нөөцөлсөн docId/revIndex бүртгэлийнхээс өөр |
| `DOC_ID_RESERVED` | 409 | өөр бүртгэгдээгүй QR тамга docID-г бага байрлалд нөөцөлсөн |
| `SIGNER_MISMATCH` / `SIGNER_CERT_INVALID` | 409 | гэрчилгээний байгууллага URL-тэй таарахгүй / гэрчилгээ хүчингүй |
| `DOC_ID_CONFLICT` / `PRIOR_MISMATCH` / `REGISTRY_CONFLICT` | 409 | иргэний бүртгэлтэй ижил гинжийн дүрэм |
| `RATE_LIMITED` / `STATE_UNAVAILABLE` | 429 / 503 | `ApiError.retryable`, `retryAfterMs` |
| — | 403 | `ForbiddenError` — `SEAL:<orgEtsi>` эрхгүй |

### Багц тамга — `eid.seal.sealBatch` (Unreleased, CA 2026-12-10)

```ts
const r = await eid.seal.sealBatch("NTRMN-6235972", [
  { digest: sha256(doc1) },
  { digest: sha256(doc2), docId, revIndex: 1 }, // QR нөөц (`sealForDocument`-тэй ижил)
]);
r.signatures[0].signature; // `items[0]`-ийн ECDSA гарын үсэг (DER); дараалал хадгалагдана
r.certificate;             // нэг удаа, бүх гарын үсэгт нийтлэг
```

- `POST /seal/{orgEtsi}/batch` `{items:[{digest, hashType?, docId?, revIndex?}]}` — 1…100 digest нэг хүсэлтээр
  (`SEAL:<orgEtsi>` эрх, алдаа `seal`-тэй ижил). Item бүрийн digest урт / `docId` + `revIndex` (SHA-256) сүлжээнд гарахаас
  өмнө шалгагдана; 0 эсвэл >100 item → `ValidationError`.
- `signatures[i]` нь `items[i]`-ийнх. Гарын үсэг бүрийг хариуны гэрчилгээгээр (e-Seal профайл) digest бүр дээр шалгана —
  таарахгүй бол `ValidationError`.
- Бүгд эсвэл юу ч биш: **400 `REQUEST_INVALID`** (`items[i]: …` — буруу / давхардсан digest, бие >64 KiB) →
  `RequestInvalidError`; **503 `SEAL_BATCH_TIMEOUT`** (60 с-д дуусаагүй) → `ApiError`, юу ч тамгалагдаагүй — бүхлээр нь
  эсвэл жижгээр давт; **429 `RATE_LIMITED`** — RP-д минутад 300 **digest** (багц үлдэгдэл квотоос том бол бүхлээрээ
  татгалзана; `retryAfterMs`). 403 / 409 / `SEAL_SERVICE_DISABLED` нь `seal`-тэй ижил.

### Тамганы эрх хүсэх — RP-ийн санаачилсан (0.47.0)

Операторгүйгээр: танай системд байгууллагын **Гүйцэтгэх захирал**-ыг eID-ээр нэвтрүүлж (AUTHENTICATION session), тэр
session-оор эрхийн хүсэлт илгээнэ. Захирал eID аппдаа RP-ийн нэр, байгууллагыг харж **PIN2**-оор зөвшөөрнө. Биллинг
тооцохгүй; `SEAL:<orgEtsi>` эрх урьдчилж шаардахгүй.

```ts
import {
  ForbiddenError, AuthSessionTooOldError, AuthSessionAlreadyUsedError, SealGrantRequestError,
} from "@gerege-systems/eid-mongolia-sdk";
import { sealPdf } from "@gerege-systems/eid-mongolia-sdk/pades";

// 1. Захирлыг нэвтрүүлнэ (танай RP-ийн auth session, OK-оор дууссан) — sessionId-г хадгална.
const session = await eid.auth.notificationByEtsi("PNOMN-12345678", [{ type: "displayTextAndPIN", displayText60: "Нэвтрэх" }]);
const result = await eid.session.waitForResult(session.sessionId, { expiresAt: session.expiresAt });
eid.validator.validateAuth(result, session.acsp!); // нэвтрэлт OK байх ёстой

// 2. Нэвтрэлтээс хойш 5 минутын дотор хүсэлт илгээнэ — push зөвхөн тэр захирал руу очно.
try {
  const g = await eid.seal.requestGrant("NTRMN-6235972", session.sessionId); // 202 {grantId, status: "PENDING", expiresAt}
  // 3. Захирал PIN2-оор зөвшөөрөх хүртэл хүлээнэ.
  await eid.seal.waitForGrant(g.grantId, { timeoutMs: 10 * 60_000 });
  // 4. Одоо /seal/{orgEtsi} ажиллана.
  const sealed = await sealPdf(eid.seal, "NTRMN-6235972", pdfBytes);
} catch (e) {
  if (e instanceof ForbiddenError && e.code === "NOT_ORG_CEO") {
    // нэвтэрсэн хүн байгууллагын улсын бүртгэлээр баталгаажсан Гүйцэтгэх захирал биш
  } else if (e instanceof AuthSessionTooOldError || e instanceof AuthSessionAlreadyUsedError) {
    // захирлыг дахин нэвтрүүлж шинэ session-оор хүснэ
  } else if (e instanceof SealGrantRequestError) {
    // e.outcome: "REJECTED" | "EXPIRED" | "FAILED" | "REVOKED" → шинэ нэвтрэлт + хүсэлт; "TIMEOUT" → ижил grantId-аар дахин хүлээж болно
  } else throw e;
}
```

- `requestGrant(orgEtsi, sessionId)` — `POST /seal/grants` `{orgEtsi, sessionId}` → `SealGrantRequest` (`grantId`,
  `status: "PENDING"`, `expiresAt`). `sessionId` — танай RP-ийн эхлүүлсэн, сүүлийн **5 минутад** OK-оор дууссан
  AUTHENTICATION session; түүний хүн байгууллагын улсын бүртгэлээр баталгаажсан **Гүйцэтгэх захирал** байх ёстой, push
  зөвхөн түүн рүү. **Нэг session — нэг хүсэлт**; ижил session-ээр дахин дуудвал ижил PENDING хүсэлтийг буцаана.
- `grantStatus(grantId)` — `GET /seal/grants/{grantId}`: `status` = `PENDING` | `APPROVED` | `REJECTED` | `EXPIRED` |
  `FAILED` | `REVOKED`; `approvedAt`, `revokedAt`, `failure`. Зөвхөн хүсэлтийн эзэн RP (бусад нь `SealGrantNotFoundError`).
  Эрх **цуцлагдтал хүчинтэй** (захирал eID аппаас, эсвэл оператор цуцална → `REVOKED`; `expiresAt` нь зөвхөн PENDING
  хүсэлтийг зөвшөөрөх хугацаа).
- `waitForGrant(grantId, { timeoutMs = 15 мин, intervalMs = 3 с, signal })` — APPROVED болтол асууж буцаана;
  REJECTED / EXPIRED / FAILED / REVOKED / хугацаа дууссан → `SealGrantRequestError` (`outcome`, `grantId`, `failure`).
  429/503 + Retry-After-ийг `waitForCertificate`-тэй адил хүлээнэ.
- `eid.organization.sealGrants(personEtsi)` — `GET /organization/seal-grants/etsi/{personEtsi}` (PKI_READ; иргэн сүүлийн
  24 цагт танай RP-ээр нэвтэрсэн): иргэн улсын бүртгэлээр Гүйцэтгэх захирал байгаа байгууллага бүр
  (`orgEtsi`, `orgName`, `orgStatus`) ба тэдгээрийн эрхүүд (`grants[]`: `grantId`, `rpName`, `rpDomain?`, `status`,
  `createdAt`, `decidedAt?`, `expiresAt?`, `approverName?`, `sealCount`, `sealCount30d`, `lastSealedAt`). Энгийн RP зөвхөн
  өөрийн эрхийг харна. Зөвхөн унших.
- Алдаа (`requestGrant`): **400 `REQUEST_INVALID`** → `RequestInvalidError`; **403 `RP_NOT_REGISTERED` | `NOT_ORG_CEO`** →
  `ForbiddenError` (`e.code`); **404 `AUTH_SESSION_NOT_FOUND`** → `AuthSessionNotFoundError` (өөр RP-ийн session ч мөн),
  **404 `ORG_NOT_FOUND`** → `ApiError`; **409** `AUTH_SESSION_WRONG_FLOW` / `AUTH_SESSION_NOT_COMPLETED` /
  `AUTH_SESSION_TOO_OLD` / `AUTH_SESSION_ALREADY_USED` → `AuthSessionWrongFlowError` / `AuthSessionNotCompletedError` /
  `AuthSessionTooOldError` / `AuthSessionAlreadyUsedError`; `ORG_NOT_ACTIVE` → `OrgNotActiveError`; `RP_NOT_ACTIVE` →
  `RpNotActiveError`; `SEAL_GRANT_ALREADY_APPROVED` → `SealGrantAlreadyApprovedError`; `RP_PERMISSIONS_FULL` →
  `RpPermissionsFullError`; `SEAL_APPROVER_UNAVAILABLE` → `SealApproverUnavailableError`; **429 `RATE_LIMITED`** →
  `ApiError` (`retryAfterMs`). Кодын жагсаалт: `SEAL_GRANT_ERROR_CODES`. Go: `Seal.RequestGrant` / `GrantStatus` /
  `Organization.SealGrants`.

### Тамганы эрх, түлхүүр, хүчинтэй хугацаа (0.45.0)

- **Эрх (`SEAL:<orgEtsi>`) — байгууллагын зөвшөөрлөөр.** Эрхийг **танай RP өөрөө хүсч** болно (дээрх «Тамганы эрх хүсэх»,
  0.47.0), эсвэл eID-ийн оператор хүсэлт үүсгэнэ. Хоёр замд ч тухайн байгууллагын **улсын бүртгэлээр баталгаажсан**
  Гүйцэтгэх захирал/ADMIN eID аппдаа RP-ийн нэр, домэйн, байгууллагын нэр, регистрийн дугаарыг харж **PIN2**-оор зөвшөөрсний
  дараа л эрх үүснэ. Зөвшөөрөх хүртэл (татгалзсан, хугацаа дууссан үед ч) тамгалалт ба
  гэрчилгээний хүсэлт (`seal`, `sealPdf`, `requestCertificate`, `getCertificateRequest`) `ForbiddenError` 403
  (`getCertificate` эрх шаардахгүй). Оператор эрхийг хассан эсвэл байгууллага цуцлагдсан бол эрх хүчингүй болно (403). Эрхтэй
  байх хугацаанд RP-ийн нэр, callback host, mTLS гэрчилгээний subject өөрчлөгдөхгүй (операторын талын дүрэм — өөрчлөх бол
  эрхийг дахин авна).
- **Түлхүүр.** Тамганы түлхүүр нь ECDSA P-256, eID-ийн серверт хадгалагдах **программын түлхүүр** (HSM-ийн түлхүүрээр
  боогдсон) — **QSCD биш**. Гэрчилгээний түвшин `QUALIFIED` (Монгол Улсын хуулиар; QcSSCD-гүй) — ЕХ-ны qualified биш.
- **Хүчинтэй хугацаа, сунгалт.** Гэрчилгээ 3 жил хүчинтэй. Сунгалт = шинэ хүсэлт (`requestCertificate`): шинэ түлхүүр, шинэ
  гэрчилгээ гарч, өмнөх нь цуцлагдана (superseded). Өмнөх гэрчилгээгээр тамгалсан баримт цагийн тэмдэгтэй бол хүчинтэй
  хэвээр — `sealPdf`-ийн гаралт (PAdES-BASELINE-LT) үүнийг хангана.
- **Цуцлалт.** Цуцлагдсаны дараа `seal` / `sealPdf` / `getCertificate` → `SealCertRevokedError`; цуцлалтаас ӨМНӨ
  тамгалсан баримт шалгалтад хүчинтэй хэвээр (`revoked_after_signing`).
- **Гуравдагч шалгагч.** Гинж Монгол Улсын үндэсний Root CA хүртэл; OCSP / CRL хаяг гэрчилгээнд бий. Үндэсний Root-ийг
  гараар итгэмжлээгүй бол Adobe болон ЕХ-ны шалгагчид тамгыг итгэмжлэгдсэн / qualified гэж харуулахгүй.

| HTTP `code` | Алдаа | Хаана | Юу хийх |
|---|---|---|---|
| 409 `ORG_NOT_ACTIVE` | `OrgNotActiveError` | `seal`, `sealPdf`, `requestCertificate` | байгууллага ACTIVE биш — сэргэтэл давтахгүй |
| 409 `SEAL_NOT_ISSUED` | `SealNotIssuedError` | `seal`, `sealPdf`, `getCertificate` | гэрчилгээ олгогдоогүй — `requestCertificate` |
| 409 `SEAL_CERT_REVOKED` | `SealCertRevokedError` | `seal`, `sealPdf`, `getCertificate` | цуцлагдсан — шинэ гэрчилгээ хүснэ |
| 409 `SEAL_CERT_EXPIRED` | `SealCertExpiredError` | `seal`, `sealPdf`, `getCertificate` | хугацаа дууссан — шинэ гэрчилгээ хүснэ |
| 409 `SEAL_CERT_NOT_YET_VALID` | `SealCertNotYetValidError` | `seal`, `sealPdf`, `getCertificate` | хүчинтэй хугацаа эхлээгүй |
| 409 `SEAL_KEY_UNAVAILABLE` | `SealKeyUnavailableError` | `seal`, `sealPdf` | түлхүүр серверийн тохиргоонд алга — eID-ийн тусламжид хандана |
| 409 `SEAL_APPROVER_UNAVAILABLE` | `SealApproverUnavailableError` | `requestCertificate` | идэвхтэй eID-тэй ADMIN алга |
| 404 `SEAL_REQUEST_NOT_FOUND` | `SealRequestNotFoundError` | `getCertificateRequest`, `waitForCertificate` | хүсэлтийн id буруу |
| 503 `SEAL_SERVICE_DISABLED` | `SealServiceDisabledError` | `seal`, `sealPdf`, `requestCertificate` | оператор унтраасан — давтахгүй |

Бүгд `ApiError`-ийн дэд анги (`status`, `code`, `body` хэвээр; `retryable` false) — өмнөх `instanceof ApiError` /
`e.code` салаалалт хэвээр ажиллана. Кодын жагсаалт: `SEAL_ERROR_CODES` (`SealErrorCode`). 403 → `ForbiddenError`, 429
`RATE_LIMITED` → `ApiError` (`retryable`).

```ts
import { SealCertRevokedError, SealCertExpiredError, SealNotIssuedError, OrgNotActiveError } from "@gerege-systems/eid-mongolia-sdk";

try {
  await sealPdf(eid.seal, org, pdfBytes);
} catch (e) {
  if (e instanceof SealNotIssuedError || e instanceof SealCertRevokedError || e instanceof SealCertExpiredError) {
    // идэвхтэй тамганы гэрчилгээ алга → eid.seal.requestCertificate(org) (байгууллагын ADMIN PIN2-оор батална)
  } else if (e instanceof OrgNotActiveError) {
    // байгууллага түр зогссон / цуцлагдсан — давтахгүй
  } else throw e;
}
```

### Тамганы гэрчилгээ олгуулах (0.43.0)

Гэрчилгээг RP ч, оператор ч шууд гаргахгүй — **хүсэлт** үүсгэнэ. Байгууллагын хүчинтэй **ADMIN** төлөөлөгч бүр (идэвхтэй
eID төхөөрөмжтэй, ≤ 5) eID аппад «"<байгууллага>"-ын цахим тамганы гэрчилгээ олгохыг зөвшөөрч байна» хүсэлт хүлээн авч
**PIN2**-оор батална. Нэг ADMIN баталмагц гэрчилгээ гарна (`ISSUED`); татгалзвал `REJECTED`; батлах хугацаа (гарын
үсгийн session TTL + 2 мин) дуусвал `EXPIRED`.

```ts
import { SealApproverUnavailableError, SealCertificateRequestError } from "@gerege-systems/eid-mongolia-sdk";

const req = await eid.seal.requestCertificate("NTRMN-6235972"); // 202 {requestId, status: "PENDING", expiresAt, approvers}
try {
  const cert = await eid.seal.waitForCertificate("NTRMN-6235972", req.requestId, { timeoutMs: 10 * 60_000 });
  // cert: {certificate (DER), serialNumber, notBefore, notAfter, certificateLevel, …} — getCertificate-тэй ижил хэлбэр
} catch (e) {
  if (e instanceof SealCertificateRequestError) {
    // e.outcome: "REJECTED" | "EXPIRED" | "FAILED" → шинэ хүсэлт; "TIMEOUT" → ижил requestId-аар дахин хүлээж болно
  } else if (e instanceof SealApproverUnavailableError) {
    // (requestCertificate) байгууллагад идэвхтэй eID-тэй ADMIN алга
  } else throw e;
}
```

- `requestCertificate(org)` — `POST /seal/certificate/{orgEtsi}` → `SealCertificateRequest` (`requestId`, `status:
  "PENDING"`, `createdAt`, `expiresAt`, `approvers`). Байгууллагад PENDING хүсэлт байвал CA түүнийг буцаана (шинэ push үгүй).
- `getCertificateRequest(org, requestId)` — `GET /seal/certificate/{orgEtsi}/requests/{requestId}`: `status` = `PENDING` |
  `APPROVED` (олгогдож байна) | `ISSUED` (`certificate` бөглөгдсөн) | `REJECTED` | `EXPIRED` | `FAILED` (`failure`:
  `SEAL_ISSUANCE_FAILED` | `PUSH_FAILED` | `SEAL_SERVICE_DISABLED`). Нэг удаагийн шалгалт (өөрийн UI poll).
- `waitForCertificate(org, requestId, { timeoutMs = 15 мин, intervalMs = 3 с, signal })` — ISSUED болтол асууж гэрчилгээг
  буцаана; REJECTED / EXPIRED / FAILED / хугацаа дууссан → `SealCertificateRequestError` (`outcome`, `requestId`,
  `failure`). 429/503 + Retry-After (`ApiError.retryable`) — Retry-After-ийг хүлээгээд үргэлжилнэ; `signal` тасрахад
  `signal.reason`.
- Алдаа: **409 `SEAL_APPROVER_UNAVAILABLE`** → `SealApproverUnavailableError`; **409 `ORG_NOT_ACTIVE`** →
  `OrgNotActiveError` (0.45.0; өмнө code-гүй 409) — байгууллага ACTIVE биш;
  **404 `SEAL_REQUEST_NOT_FOUND`** → `SealRequestNotFoundError` (өөр байгууллагын id ч мөн); 403 → `ForbiddenError`
  (`SEAL:<orgEtsi>` эрхгүй); **429 `RATE_LIMITED`** → `ApiError` (`retryAfterMs`) — байгууллагад цагт 5 хүсэлт (PIN2 push
  спамаас хамгаална). Хүсэлтийн төлөвийн poll тооцоонд орохгүй; **503 `SEAL_SERVICE_DISABLED`** →
  `SealServiceDisabledError` (доорх).

### Үйлчилгээ унтраалттай — `SealServiceDisabledError` (503 `SEAL_SERVICE_DISABLED`)

eID-ийн оператор тамганы хоёр үйлчилгээг платформ даяар тус тусад нь унтрааж чадна. Унтраалттай үед CA
`503 {"error", "code": "SEAL_SERVICE_DISABLED", "service"}` буцаана (Retry-After-гүй) — SDK `SealServiceDisabledError`
(`ApiError`-ийн дэд анги; `status: 503`, `code`, `service`) шиднэ:

| `service` | Хаана | Утга |
|---|---|---|
| `"issuance"` | `eid.seal.requestCertificate` | гэрчилгээ олголт унтраалттай — шинэ хүсэлт авахгүй |
| `"sealing"` | `eid.seal.seal`, `sealPdf` | тамгалалт унтраалттай |

```ts
import { SealServiceDisabledError } from "@gerege-systems/eid-mongolia-sdk";

try {
  await sealPdf(eid.seal, "NTRMN-6235972", pdfBytes);
} catch (e) {
  if (e instanceof SealServiceDisabledError) {
    // e.service: "issuance" | "sealing" | undefined — хэрэглэгчид «үйлчилгээ түр унтраалттай»; автоматаар давтахгүй
  } else throw e;
}
```

- `retryable` үргэлж `false`: хэзээ асахыг CA хэлэхгүй тул SDK (`sealPdf`, `waitForCertificate`) давтахгүй, шууд шиднэ.
  Бусад 503 (ж: `STATE_UNAVAILABLE` + Retry-After) хэвээр `ApiError` (`retryable`).
- Хүлээгдэж буй хүсэлтийг ADMIN баталсан ч олголт унтраалттай бол хүсэлт `FAILED`, `failure: "SEAL_SERVICE_DISABLED"`
  (гэрчилгээ гарахгүй) — `waitForCertificate` → `SealCertificateRequestError` (`outcome: "FAILED"`, `failure`); олголт
  асмагц шинэ хүсэлт үүсгэнэ.
- Хэзээ ч унтардаггүй: `getCertificate`, `getCertificateRequest` / `waitForCertificate`-ийн poll, шалгалт
  (`validatePdf`, CA `/v3/validate/*`), OCSP/CRL — өмнө тамгалсан баримт хүчинтэй хэвээр.
- Амьд төлөв: [`/.well-known/eid`](https://rp.eidmongolia.mn/.well-known/eid)-ийн `seal` блок — `{issuanceEnabled,
  sealingEnabled, disabledCode: "SEAL_SERVICE_DISABLED"}`.
- `certificateLevel` (`getCertificate`, `seal`-ийн хариу) нь гэрчилгээнээс өөрөөс нь: QcSSCD байвал `QSCD`, үгүй бол
  `QUALIFIED`.

## 3j. Бүтэц нь эвдэрсэн PDF-ийг хөтөч дотор засах — `@gerege-systems/eid-mongolia-sdk/repair`

Зарим PDF нээгддэг ч файлын бүтэц нь эвдэрсэн байдаг: xref-ийн буруу байрлал, trailer-ийн буруу `/Size`, `%PDF`-ийн өмнөх илүү
байт. `/pades` ийм файлыг `PDF_INVALID` гэж татгалзана (энэ хэвээр). `repairPdf` нь
[qpdf](https://github.com/qpdf/qpdf) 12.4.4-ийн WebAssembly build-ээр цэвэр хуулбар гаргана — **файл сервер рүү ОЧИХГҮЙ**.

> **Гарын үсэг эх файлд биш, ЗАССАН ХУУЛБАРТ зурагдана.** qpdf файлыг дахин бичдэг тул байт, hash нь эхийнхээс өөр. Иргэнд
> «файл эвдэрсэн байсан, засварласан хуулбарт гарын үсэг зурна» гэж хэлж, хуулбарыг (яг тэр байтуудыг) харуулаад зөвшөөрүүл.
> SDK хэзээ ч өөрөө засахгүй; `warnings`-д `REPAIRED_COPY` үргэлж байна. SDK алдагдсан хуудас,
> тодорхойгүй хувилбарыг илрүүлж татгалздаг ч хуудсыг зурж харьцуулдаггүй: апп гарын үсэг зуруулахын өмнө эх файл, хуулбар хоёрын
> **зурсан хуудсыг харьцуулах, эсвэл иргэнээр хуулбарыг хянуулах ЗААВАЛ**.

```bash
npx eid-mongolia-repair-assets public/eid-repair      # build үед; git-д commit хийхгүй
```

```ts
import { repairPdf, RepairError } from "@gerege-systems/eid-mongolia-sdk/repair";
import { PadesError, suggestPlacement } from "@gerege-systems/eid-mongolia-sdk/pades";

try {
  await suggestPlacement(pdf, rect);
} catch (e) {
  if (!(e instanceof PadesError) || e.code !== "PDF_INVALID") throw e;
  const r = await repairPdf(pdf, { assetsBase: "/eid-repair/", signal: controller.signal });
  await confirmRepairedCopy(r.pdf, r.warnings);       // иргэн хуулбарыг үзээд зөвшөөрнө
  pdf = r.pdf;                                        // цаашид ЗӨВХӨН хуулбар: prepare, харуулах, хадгалах
}
```

`repairPdf(file, { assetsBase, signal?, timeoutMs? })` → `{ pdf, pages, warnings }`. Файл бүрд шинэ Web Worker; дууссан,
цуцлагдсан (`AbortError`) эсвэл `timeoutMs` (анхдагч 30 с, гарын үсгийн хайлт орно, asset татах хугацаа орохгүй) хэтэрсэн үед устна. Оролт, гаралт тус
бүр ≤ 10 223 616 байт (§3d `prepare`), WASM санах ой ≤ 256 MiB. Гаралтыг SDK `/pades`-ийн ижил бүтцийн шалгалтаар дахин
шалгаж, хуудас > 0 байхыг шаардана. Хуудасны агуулгын stream-үүд хувиралгүй хуулагдана.

**Харагдах зүйл алдагдаагүй, солигдоогүй нь батлагдвал л засна.** Татгалзах тохиолдол:
- `CONTENT_LOST` — хуудас алга, гэмтсэн эсвэл `/Count` зөрсөн; тасарсан файл; баримтаас (`/Root`, `/Info`-оос эхлэн) лавласан объект файлд алга;
  агуулгын stream задрахгүй эсвэл урт нь буруу; qpdf 12.4.4-ийн мэдэгдэж буй хоргүй анхааруулгаас өөр анхааруулга гарсан. Зураг,
  фонтын stream-ийг задалж шалгадаггүй, байтаар нь хуулна.
- `REVISION_UNDECIDED` — xref-ийг сэргээх шаардлагатай ч нэг объект хоёр тодорхойлогдсон (object stream-ийг оруулаад), олон хувилбартай
  (linearized, hybrid файл ч) эсвэл шахаагүй хавсаргасан PDF-тэй; мөн сүүлийн хувилбар нь тасарсан, сүүлийн `startxref` нь дугааргүй. Xref нь бүтэн олон хувилбартай
  файл (ж: зөвхөн `/Size` буруу) засагдана.

**Гарын үсэгтэй ба шифрлэгдсэн файлыг засахгүй** — дахин бичвэл өмнөх гарын үсэг эвдэрнэ. Түүхий файл (object stream-ийг
задалж), qpdf-ийн уншсан объектууд, гаралт гурвыг шалгана: гарын үсгийн толь, `/ByteRange`, `/Perms`, утгатай гарын үсгийн
талбар → `SIGNED`; `/Encrypt` → `ENCRYPTED`; задрахгүй object stream, эвдэрсэн гарын үсгийн талбар, `/SigFlags`-ийн AppendOnly
бит → `SIGNATURE_UNDECIDED`. Хоосон гарын үсгийн талбар саад болохгүй, хуулбарт үлдэнэ. Хязгаар: гарын үсгийн ул мөр бүхэлдээ
устсан (тасарсан) файлыг таних боломжгүй; эсрэгээр эдгээр нэр текст эсвэл хавсралтад байвал илүүц татгалзаж болно.
Хуулбар файлын сүүлийн `startxref`-ийг дагадаг тул апп иргэнд засварласан хуулбарыг заавал харуулна.

`RepairError.code`: `UNSUPPORTED_ENVIRONMENT`, `INPUT_TOO_LARGE` (хоосон эсвэл хэт том), `OUTPUT_TOO_LARGE`, `ASSETS_UNAVAILABLE`
(`retryable`; CSP-ээр хаагдсан ч), `SIGNED`, `ENCRYPTED`, `SIGNATURE_UNDECIDED`, `CONTENT_LOST`,
`REVISION_UNDECIDED`, `TIMEOUT`, `REPAIR_FAILED` (PDF биш, хуудасны мод алга).
`warnings[].code`: `REPAIRED_COPY` (үргэлж), `DAMAGE_REPAIRED` (`count`, `details` — qpdf-ийн мессеж; баримтын хэсэг агуулж болох
тул логлохгүй; `%PDF`-ийн өмнөх илүү байтыг qpdf мэдээлдэггүй тул тэр үед байхгүй), `PDF_NEAR_LIMIT`.

**Хост дээр.** Asset-ууд хуудастай **нэг origin** дээр; COOP/COEP хэрэггүй. `manifest.json` — `Cache-Control: no-cache`,
`qpdf-<хувилбар>-<hash>/*` — `public, max-age=31536000, immutable`; `.br` / `.gz` хажууд нь бэлэн. `*.js`-д worker-ийн CSP:
`default-src 'none'; script-src 'self' 'wasm-unsafe-eval'`. Хуудсанд `worker-src 'self'; connect-src 'self'` хангалттай
(`'wasm-unsafe-eval'` зөвхөн worker-т). Хөтөч: Chrome 95+, Firefox 100+, Safari 15.4+. `NOTICE.txt`, `LICENSES.txt`-ийг asset-тай
хамт үйлчил (qpdf — Apache-2.0).

**WASM-ийн гарал.** `scripts/qpdf-wasm/`: qpdf, zlib, libjpeg-turbo-гийн албан ёсны архив (sha256), emscripten image (digest)
бэхлэгдсэн; CI ба Release угсарч гаралтыг `SHA256SUMS`-тэй тулгана.

## 4. QR ба ижил төхөөрөмж — device link v3

Иргэн өөр төхөөрөмжийн дэлгэц дээрх **QR**-ийг утсаараа уншина, эсвэл RP-ийн сайт/аппыг eID апптай **ижил
утсан** дээр нээсэн бол товчоор аппыг нээнэ (**Web2App** — утасны браузер, **App2App** — RP-ийн апп). Холбоосыг
ЗӨВХӨН RP backend `buildDeviceLink`-ээр угсарна (Smart-ID RP-API v3 «dynamic link»):

```
QR:      {deviceLinkBase}?deviceLinkType=QR&elapsedSeconds={E}&sessionToken={T}&sessionType=auth&version=1.0&lang=mon&authCode={A}
Web2App: {deviceLinkBase}?deviceLinkType=Web2App&sessionToken={T}&sessionType=auth&version=1.0&lang=mon&authCode={A}
```

- `authCode = BASE64URL(HMAC-SHA256(sessionSecret, …))` — холбоосын төрөл, session, RP-ийн challenge, callback-ийг
  хамгаална. Сервер төрлийг session-д бэхэлж, гарын үсгийн `flowType` = тэр төрөл (хуурамчлах боломжгүй).
- **QR секунд тутам шинэчлэгдэнэ** (`elapsedSeconds = floor(now − receivedAt)`); ~20 секундээс хуучин QR-ийг
  сервер татгалзана → SMS/мессенжерээр дамжуулсан холбоос ажиллахгүй.
- `sessionToken`, **`sessionSecret`-ийг зөвхөн backend-д** хадгална — браузер/апп руу ХЭЗЭЭ Ч бүү гарга.
  Браузер QR-ийн бэлэн холбоосыг backend endpoint-оос секунд тутам авна.
- QR ба товч хоёуланг нэг хуудсанд харуулах бол НЭГ session (`callbackUrl`-тай) эхлүүлж хоёр холбоос угсарна.
  Web2App/App2App нь `callbackUrl`-тай session-д л хүчинтэй.
- Гэрээ: [developer.eidmongolia.mn](https://developer.eidmongolia.mn/) ба ca-eidmongolia-mn `docs/DEVICE_LINK_V3.md`.

```ts
import { buildDeviceLink, type DeviceLinkSession } from "@gerege-systems/eid-mongolia-sdk";

// backend — session эхлүүлээд бүх хариуг СЕРВЕРТ хадгална (sessionToken/sessionSecret/receivedAt/acsp)
const s = await eid.auth.deviceLinkAnonymous(
  [{ type: "displayTextAndPIN", displayText60: "Хаан Банк-д нэвтрэх" }],
  { callbackUrl: "https://bank.example.mn/auth/eid/callback?state=…" }, // товч харуулах бол; host нь callbackHosts-д,
  // зам нь үргэлж /auth/eid/callback болж нормчлогдоно (зөвхөн query хадгалагдана), https заавал
);
store.put(s.sessionId, s);
res.json({ sessionId: s.sessionId, vc: s.vc }); // браузерт ЗӨВХӨН эдгээр

const link = (s: DeviceLinkSession, type: "QR" | "Web2App" | "App2App") =>
  buildDeviceLink({
    deviceLinkBase: s.deviceLinkBase!,
    deviceLinkType: type,
    sessionToken: s.sessionToken!,
    sessionSecret: s.sessionSecret!,
    sessionType: "auth",
    lang: "mon",
    receivedAt: s.receivedAt, // SDK хариу хүлээн авсан мөчийг тэмдэглэнэ
    rpChallenge: s.acsp!.rpChallenge,
    relyingPartyName: s.acsp!.relyingPartyName,
    interactions: s.acsp!.interactions,
    initialCallbackUrl: s.acsp!.initialCallbackUrl, // QR-д authCode-д орохгүй
  });

// GET /eid/qr?sessionId=…  → браузер 1 секунд тутам дуудаж QR-ийг дахин зурна (Cache-Control: no-store)
app.get("/eid/qr", (req, res) => {
  const s = store.get(String(req.query.sessionId)); // өөрийн browser session-д хамаарахыг шалга
  if (!s) return res.sendStatus(404);
  res.set("Cache-Control", "no-store").json({ link: link(s, "QR") });
});
// гар утсанд: товчны href = link(s, "Web2App") (нэг удаа, шинэчлэхгүй)
```

SSE/WebSocket-оор түлхэх бол `qrDeviceLinkTicker(input, (link) => send(link))` — шууд нэг, дараа нь секунд тутам
холбоос гаргаж, буцаасан функцээр зогсооно (session дуусах/клиент салахад заавал).

**Харуулсан төрлөө заавал тулга (relay хаалт).** `expectedFlowType` = RP-ийн харуулсан холбоосын төрөл:

```ts
// QR хуудас → poll-оор дууссан үр дүн
eid.validator.validateAuth(result, s.acsp!, { expectedFlowType: "QR" });

// Web2App/App2App товч → апп callback URL-д `userChallengeVerifier` нэмж буцна
eid.validator.validateAuth(result, s.acsp!, {
  expectedFlowType: "Web2App", // RP-ийн апп дахь товч бол "App2App"
  userChallengeVerifier: callbackQuery.get("userChallengeVerifier") ?? undefined,
});
// push (notificationBy*) → "Notification"
```

QR ба товч хоёуланг харуулсан хуудсанд: callback-аар ирсэн үр дүнг `Web2App`/`App2App`-аар, poll-оор ирснийг
`QR`-аар шалга (товчоор нээгдсэн session зөвхөн callback-аар дуусна).

> ⚠️ **Legacy холбоос хасагдсан.** Статик `{deviceLinkBase}?sessionId=…&vc=…` холбоосыг сервер 2026-10-07-нд,
> түүнийг угсардаг `deviceLink` / `openOrShowQR`-ийг SDK 0.16.0-д хассан — зөвхөн v3 (`buildDeviceLink`) ажиллана.
> v3 (`flowType`, `userChallengeVerifier`) iOS 2.2.3 (59) / Android 60-аас дэмжигдэнэ; сервер албадах доод хувилбар 2026-10-20-ны байдлаар iOS ≥ 2.2.8, Android ≥ 91
> (`/mobile/app-config`, §«eID аппын доод хувилбар»).

## Аюулгүй байдал — яагаад `validator` заавал

`endResult === "OK"` гэдэгт **дангаар нь итгэхгүй**. RP-API эвдэрсэн/proxy хийгдсэн бол хуурамч
OK ирж болзошгүй. Иймд `ResponseValidator`:

1. `state === COMPLETE && endResult === OK`
2. Иргэний гэрчилгээг **trust anchor (Mongolian National Root CA)** хүртэл chain-аар баталгаажуулна
   (Root → National Issuing CA → Gerege Issuing CA → eID Mongolia Issuing CA → иргэн) — RFC 5280 замын шалгалт
   (Go SDK-ийн `x509.Certificate.Verify`-тэй ижил дүрэм): issuer нэр + AKI/SKI + гарын үсэг, CA basicConstraints +
   **pathLenConstraint** (04 нь `pathlen:0`), CA-ийн keyUsage keyCertSign, CA бүрийн хугацаа, **EKU** (auth →
   clientAuth, sign → emailProtection — CA-ийн профайл; CA-д EKU байвал түүнд багтах), үл таних **critical
   extension** → татгалзана. **Name constraints**-тэй CA гинжинд байвал fail-closed (CA-ийн бодит гинжинд алга).
   Хариунд гинж ирдэггүй — `intermediatesPem` өгөөгүй бол SDK-д суусан 02, 03, 04 (`CITIZEN_INTERMEDIATES_PEM`,
   0.19.0-аас). Гинжинд certificatePolicies-ийг шалгахгүй (түвшинд — 3).
3. Гэрчилгээ хүчинтэй хугацаанд + шаардсан `certificateLevel` (default `QUALIFIED`). **0.19.0-аас түвшинг
   гэрчилгээнээс тогтооно** (`certificateLevelOf`): гарын үсгийн гэрчилгээнд qcStatements QcCompliance → QUALIFIED
   (+ QcSSCD → QSCD; утас ба 2026-11-06-аас хойш олгосон USB токен QUALIFIED), qcStatements-гүй (түүнээс өмнө олгосон
   токен) → ADVANCED; нэвтрэлтийн гэрчилгээнд CA qcStatements бичдэггүй тул профайлаар → QUALIFIED: KeyUsage
   keyEncipherment (утасны P-CITIZEN-AUTH), эсвэл EKU clientAuth + emailProtection ба үндэсний policy
   `2.16.496.1.101.1.2.8` (токены P-CITIZEN-AUTH-TOKEN, 0.40.3-аас); бусад → ADVANCED. Хариуны `certificateLevel`
   түүнээс өндөр бол татгалзана; бага бол хариуныхыг авна (хуучин токены AUTH-ийг CA ADVANCED гэж зарлана). Буцаах
   `certificateLevel` = энэ утга.
4. Гарын үсгийг иргэний public key-ээр шалгана:
   - **auth** → ACSP_V2 payload (`smart-id|ACSP_V2|serverRandom|rpChallenge|userChallenge|B64(rpName)|B64(brokeredRpName)|B64(SHA-256(interactions))|interactionTypeUsed|initialCallbackUrl|flowType`, hash = хүсэлтийн `hashAlgorithm`) дээр — `flowType`, `userChallenge`, `serverRandom` ба алгоритмын downgrade-ийг мөн шалгана;
     `expectedFlowType` өгвөл `flowType` эхлүүлсэн урсгалтай ЯГ таарах, Web2App/App2App-д `userChallengeVerifier` заавал
     `initialCallbackUrl`-ийг хариуны `signature.initialCallbackUrl`-аас авна (CA урсгалаар шийднэ: QR/Notification →
     `""`, Web2App/App2App → таны callback) — зөвхөн `""` эсвэл
     таны илгээсэн callback байхад, Web2App/App2App-д заавал таны callback; өөр утга → татгалзана
   - **sign** → RP-ийн өгсөн digest дээр; `expectedFlowType` өгвөл хариуны `flowType` ЯГ таарах (гарын үсэгт ордоггүй — хариуны тулгалт)
   - алгоритм нь гэрчилгээний түлхүүртэй уях: `ecdsa-with-SHA256` зөвхөн EC P-256 түлхүүрт, RSA алгоритмууд зөвхөн
     RSA түлхүүрт (alg confusion хаалт). Hash нь үргэлж хүссэнтэй ЯГ тэнцүү. RP-API session-ий гарын үсэг CA дээр
     SplitKey RSA (одоогийн бүх мобайл гэрчилгээ) эсвэл legacy threshold ECDSA P-256-аас гарна; ECDSA credential
     зөвхөн SHA-256 digest зурдаг (өөр hash хүссэн session-д сервер гарын үсэг гаргахгүй), тиймээс SHA-384/512
     хүссэн session-д `ecdsa-with-SHA256` хариу ирвэл хуурамч гэж татгалзана.

5. Цуцлалт — `trust.revocation` (OCSP/CRL hook) → `checkRevocation`, эсвэл `checkRevocationStatus` (`"good"` /
   `"unchecked"` (soft-fail) / `"skipped"` (hook алга)). Бэлэн hook: `ocspRevocationChecker()` — гэрчилгээний AIA OCSP
   (revoked/unknown → `"revoked"`; хариугүй → `"unknown"`, горим шийднэ). Өөр checker/горимоор нэг удаа: `checkRevocationWith`.
6. **Issuer ба зориулалт (0.19.0-аас анхдагч):** `allowedIssuerSkis` анхдагч `[CITIZEN_ISSUING_CA_SKI]` (trust anchor
   тохируулсан үед) — зөвхөн иргэний Issuing CA (04)-ийн гэрчилгээ (ижил root-ийн доорх байгууллагын 05 г.м. хаагдана;
   унтраах: `allowAnyIssuer: true`); `checkKeyUsage` анхдагч `true` — auth → KU digitalSignature + EKU clientAuth,
   sign → KU nonRepudiation (CA-ийн профайл) — нэвтрэлтийн (PIN1) түлхүүрийн гарын үсэг `validateSign`-д тэнцэхгүй
   (унтраах: `checkKeyUsage: false`, зөвлөхгүй). `schemeName` — CA-ийн `acsp_scheme_name` (анхдагч `smart-id`).

Аль нэг алхам бүтэлгүйтвэл `ValidationError` шиднэ — хариунд **итгэхгүй**. Алдааны текстэд иргэний нэр, PNOMN, РД
ордоггүй (`NetworkError.op`-д замыг `/etsi/…` болгоно) — шууд лог руу бичиж болно.

## Алдааны төрлүүд

| Алдаа | Утга |
|---|---|
| `AuthenticationError` | 401 — API secret буруу/байхгүй; CA-ийн JSON бол `.serverMessage` (+ `.code`), proxy-ийнх бол алга (`.body`, `.headers`) |
| `ForbiddenError` | 403 — IP allowlist / mTLS / RP-ийн эрх; onBehalfOf татгалзвал `.code` (`OnBehalfErrorCode`) |
| `SessionFailedError` | endResult ≠ OK (TIMEOUT, USER_REFUSED…) — `.endResult`-оор салга |
| `ValidationError` | cert chain/signature/level шалгалт бүтэлгүйтсэн |
| `NoSigningCertificateError` | 409 `NO_SIGNING_CERTIFICATE` — гарын үсгийн гэрчилгээ / төхөөрөмж алга (sign, cert-choice start); `ApiError`-ийн дэд анги |
| `CertChoiceInvalidError` | 409 `CERT_CHOICE_INVALID` — linked sign-ийн certificate-choice хүчингүй; `ApiError`-ийн дэд анги |
| `RequestInvalidError` | 400 `REQUEST_INVALID` — хүсэлт буруу (ж: `linkedSessionID` дутуу); `ApiError`-ийн дэд анги |
| `ApiError` | бусад HTTP алдаа (`.status`, `.body`, серверийн `.code`, `.retryAfterMs`, `.headers`, `.retryable` — ж: 404 `ORG_NOT_FOUND`) |
| `ResponseTooLargeError` | хариу SDK-ийн хязгаараас их (JSON 4 MiB) — `.op`, `.limit` |
| `NetworkError` | timeout/сүлжээ (`.op` — таних тэмдэггүй зам, `.timeout`) |
| `PadesError` (`/pades`) | клиент талын PAdES — `.code` (§3d), `.retryable` |
| `DeviceLinkError` | device-link холбоос угсрах боломжгүй (`deviceLinkBase` https биш, token/secret/lang хэлбэр, төрөлд хэрэгтэй талбар дутуу) |

## mTLS (eIDAS qualified орчин)

```ts
import { Agent } from "undici";
const eid = new EidClient({
  /* … */
  dispatcher: new Agent({ connect: { cert: clientCertPem, key: clientKeyPem } }),
});
```

## Хөгжүүлэлт

```bash
npm install
npm run lint          # tsc --noEmit (үндсэн + tsconfig.button.json)
npm test              # build + node --test (pades golden — Go reference-тэй байт-ижил)
npm run golden:check  # test/fixtures/pades/golden + src/pades/assets ↔ бэхэлсэн Go commit
npm run size:pades    # /pades хөтчийн bundle gzip ≤ 300 KB
npm run test:convert-e2e   # /convert жинхэнэ LibreOffice Chromium-д (BROWSER=webkit — WebKit)
npm run test:repair-e2e    # /repair жинхэнэ qpdf WASM-тай; урьдчилан npm run build:qpdf-wasm (Docker)
```

`/pades`-ийн conformance fixture (golden: оролт, тестийн PKI-ийн гэрчилгээ, TSA/OCSP/CRL-ийн тогтмол хариу, хүлээгдэх
sha256) ба фонт/гинжийн asset-ийг Go reference-ээс `node scripts/sync-pades-golden.mjs` хуулна (`GO_SDK_COMMIT` —
tag `pades-golden-vN`, одоо v7 — `placement/` scanner vectors-той, page 0 verify хуудас алгасна, `exact` +
`expect.suggestion`); CI `--check`-ээр бэхэлсэн commit-тэй тулгана. Профайл:
Go репогийн `pades/PROFILE.md`, `PAGE_SPEC.md`, `PRECHECKS.md`, `WIRE.md`, `APPEARANCE_SPEC.md`, `PLACEMENT_SPEC.md`.

### Гэрээний шалгалт

SDK-ийн дууддаг RP-API зам бүр (`src/contract.ts`) live [`/.well-known/eid`](https://rp.eidmongolia.mn/.well-known/eid)-ийн
`endpoints`-д байх ёстой. Discovery-д байгаа ч SDK хамраагүй замууд WARN (fail биш). Сүлжээ шаарддаг тул `npm test`-д ордоггүй:

```bash
npm run test:contract
```

CI: `.github/workflows/contract.yml` — PR, `main` push, өдөр бүр 00:00 UTC, гараар.
