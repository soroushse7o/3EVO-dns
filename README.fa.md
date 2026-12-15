# device-dns — راهنمای فارسی

این پروژه یک لایه‌ی کنترل DNS شخصی است: هویت دستگاه مستقل از IP، نقش‌ها، قوانین و لاگ فعالیت. یک endpoint DoH روی `/dns-query` و یک agent محلی اختیاری روی پورت ۵۳ دارد. پیش‌فرض **allow** است: بدون قانون، همه‌چیز resolve می‌شود. اما حالت **block / whitelist-only** هم هست: با `block`، فقط قوانین صریح `allow`/`proxy`/`exit`/`l4` resolve می‌شوند و بقیه NXDOMAIN می‌گیرند. این تنظیم از پنل یا `PATCH /api/settings` قابل تغییر است و برای تست فیلتر سختگیرانه مناسب است. این پروژه برای استفاده شخصی/self-hosted است، نه SaaS چندمستأجری.

### قابلیت‌ها

- احراز هویت دستگاه با Bearer token یا HTTP Basic (`username = device ID`, `password = token`)؛ هر کوئری با دستگاه ثبت می‌شود.
- نقش‌ها: `admin` (همه‌چیز)، `operator` (دستگاه/قانون/لاگ، نه مدیریت کاربر)، `viewer` (فقط خواندن).
- قوانین global/per-device با `allow`/`block`/`proxy`/`exit`/`l4`، pattern، priority، enable/disable و note. `exit` برای SmartDNS است و آدرس یک نود خروج جدا را برمی‌گرداند؛ `l4` برای relay TCP/UDP روی پورت مشخص exit.
- نصب systemd با unit hardened، داده/رمز ادمین، uninstall/purge، و نصب یک‌خطی از ریلیز (`install-remote.sh`).
- دستگاه‌ها می‌توانند platform ثبت کنند (`ios`، `android`، `linux`، `windows`، `other`) و پنل راهنمای enrollment مربوط به هر پلتفرم را نشان می‌دهد؛ platform فقط metadata است و تنظیم واقعی کلاینت/اپ/agent با دستگاه است.
- اولویت: **device block > device allow > global allow > global block > default policy** (که allow یا block می‌تواند باشد)؛ priority کم‌تر اولویت بیشتر؛ در تساوی زمان ساخت.
- پیش‌فرض allow است؛ ولی حالت block/whitelist-only هم موجود است: بدون قانون، block = NXDOMAIN. تنظیم در پنل > Default policy یا `PATCH /api/settings` انجام می‌شود.
- لاگ آخرین ۱۰۰۰ کوئری با زمان، دستگاه، دامنه، qtype، action، upstream و قانون/پتکرن تصمیم (یا `default`)؛ فیلتر دستگاه/action؛ شمارنده‌های query/blocked و last-seen.
- ذخیره‌سازی atomic `data.json` (temp+rename) با fsync فایل/پوشه و hash رمز/توکن؛ فایل خالی به‌عنوان store خالی پذیرفته می‌شود.
- محدودیت ورود بر اساس IP و نام کاربری (۱۰ تلاش ناموفق در ۱۰ دقیقه) و حذف همه‌ی sessionها پس از تغییر رمز.
- اعتبارسنجی pattern: حذف نقطه‌ی انتهایی، تبدیل IDN به A-label، رد URL/مسیر و glob ناصالح.
- agent محلی با resolver bootstrap (`-agent-bootstrap`, پیش‌فرض `1.1.1.1:53`) تا حلقه‌ی DNS وقتی سیستم به agent وصل است رخ ندهد، و برش UDP پاسخ بر اساس EDNS/512 بایت.
- agent محلی UDP/TCP ۵۳ که کوئری را به DoH با token دستگاه می‌فرستد.
- ابزارهای `dnsq` (DNS ساده) و `dohq` (DoH با Bearer/Basic) برای تست.
- `/api/health` بدون احراز برای liveness، بدون داده‌ی حساس.
- سرورهای امنیتی HTTP (CSP، nosniff، deny frame، referrer policy) و `no-store` برای API/DoH.

### agent خروج، mTLS، failover و L4 روی agent

- **کنترل agent:** `ExitAgent` نام/exit و SPKI گواهی کلاینت را نگه می‌دارد. `POST /api/agents` agent را می‌سازد و `POST /api/agents/{id}/certificate` گواهی/کلید یک‌بارمصرف از CA محلی می‌دهد. پنل روی `-exit-agent-listen` (پیش‌فرض `127.0.0.1:9090`) با تأیید گواهی کلاینت mTLS LISTEN می‌کند؛ `/api/agent/config` و `/api/agent/heartbeat` فقط با آن گواهی کار می‌کنند. فرآیند agent با `-exit-agent-panel`، `-exit-agent-cert`، `-exit-agent-key`، `-exit-agent-proxy-listen` و `-exit-agent-dest-port` قوانین/گروه‌ها را می‌گیرد، SNI و L4 TCP/UDP را اجرا می‌کند و هر ۱۵ ثانیه heartbeat می‌فرستد.
- **Failover:** exitها `last_seen` دارند؛ ارزیابی گروه اولین exit فعال و سالم را بر اساس ترتیب گروه انتخاب می‌کند. heartbeat قدیمی‌تر از ۹۰ ثانیه یا exit غیرفعال نادیده گرفته می‌شود؛ اگر گروه هم‌پوشانی داشته ولی exit سالم نباشد، DNS NXDOMAIN می‌دهد نه allow مستقیم. تست دستی: دو exit/agent، DNS انتخاب A، توقف A، بعد از timeout انتخاب B و سرویس SNI توسط B.
- **L4 روی agent:** پیکربندی agent قوانین صریح `exit`/`l4` و گروه‌ها را می‌گیرد؛ SNI و listenerهای L4 TCP/UDP (شامل synthetic برای گروه‌ها) را شروع می‌کند. تست دستی: SNI TLS، TCP L4 HTTP 200، پاسخ UDP echo و failover SNI. بازی واقعی/lobby/ping هنوز باید با کلاینت بازی شما سنجیده شود.
- **کلاینت/پورتال:** کارت دستگاه/token برای PC/گوشی؛ plain DNS از allowlist IP مبدأ و لاگ `plain <ip>` استفاده می‌کند. token برای plain DNS در فرمت DNS وجود ندارد؛ عملی‌ترین binding IP مبدأ است (یا token DoH/agent برای کلاینت‌هایی که می‌توانند استفاده کنند). ثبت IP خودکار/پورتال همچنان سطح محصولی است.
- **پنل/API v2/کاتالوگ/ACME/به‌روزرسانی:** گروه/agent/پolicy/لاگ/تنظیمات در پنل؛ `/api/v2/*` و `/api/version`؛ `install.sh --rollback` از `devdns.prev` بازگردانی می‌کند و هر نصب نسخه‌ی قبلی را نگه می‌دارد. ACME certmagic با DNS-01/HTTP-01 و تمدید پس‌زمینه دارد؛ hot-reload TLS cache certmagic است، ولی renew واقعی در این محیط با staging تست نشده. `data/catalog/README.md` قالب کاتالوگ را تعریف می‌کند؛ فهرست ۱۷۱+ سویس جعل نشده و منبع/نسخه/لایسنس لازم است.

### گروه‌ها، API v2 و پنل

- **گروه‌ها:** selectorها می‌توانند `pattern` (دامنه/wildcard)، `regex` یا `geosite` (الگوی دامنه با کاما) باشند؛ هر گروه یک لیست مرتب exit دارد و اولین exit فعال انتخاب می‌شود. گروه‌ها بعد از قوانین صریح و پیش از policy پیش‌فرض بررسی می‌شوند؛ قوانین صریح برنده‌اند. گروه‌ها می‌توانند L4 هم داشته باشند. مدیریت با `/api/groups` یا `/api/v2/groups` و کارت Groups در پنل.
- **API v2:** `/api/v2/groups`، `/api/v2/exits`، `/api/v2/rules`، `/api/v2/devices` و `/api/v2/summary` داده‌های همان API را با `api_version: 2` می‌دهند؛ مسیرهای v1 همچنان موجودند.
- **مigration:** `Data.Version` به ۶ رفت و `Groups` persisted است؛ داده‌های قدیمی با گروه خالی لود می‌شوند. افزودن گروه، رفتار قوانین فعلی را عوض نمی‌کند.
- **کاتالوگ:** `data/catalog/README.md` قالب/الزامات کاتالوگ را تعریف می‌کند. فهرست ۱۷۱+ سویس ساخته/جعل نشده؛ منبع، نسخه و لایسنس آن باید داده شود و قالب آماده‌ی ingestion است.

### پیش‌فرض، L4 و DNS ساده

- **پیش‌فرض/وایت‌لیست:** `DefaultAction` ذخیره می‌شود (`allow` یا `block`; پیش‌فرض allow). با `PATCH /api/settings` مقدار `block` تنظیم می‌شود؛ در آن حالت فقط قوانین صریح `allow`/`proxy`/`exit`/`l4` resolve می‌شوند و بقیه NXDOMAIN. پنل > Default policy هم دسترسی دارد.
- **L4 TCP/UDP:** قانون `l4` دارد `l4_protocol` (`tcp`/`udp`)، `l4_destination` (`host:port`) و `l4_port` (پورتی که کلاینت روی exit استفاده می‌کند). DNS آدرس exit را برمی‌گرداند و کلاینت باید به `exitIP:l4_port` وصل شود. پروکسی L4 روی آن پورت listen می‌کند و به مقصد relay می‌کند؛ UDP با نگاشت per-client پاسخ را به کلاینت برمی‌گرداند. هر قانون یک protocol/port را مالک است؛ نبایت پورت را بین قوانین L4 مشترک کرد. Relay با تغییر/فعال/غیرفعال/حذف قوانین همگام می‌شود.
- **DNS ساده برای روتر/کنسول:** با `-plain-dns-listen :53` (یا آدرس دیگر) یک listener UDP/TCP بدون احراز هویت با همان قوانین و پیش‌فرض سرو می‌شود. به‌صورت پیش‌فرض فقط CIDRهای loopback/خاص مجازند؛ `-plain-allow-cidrs` محدوده‌ها را تنظیم می‌کند. روتر/کنسول معمولاً DoH/DoT/mTLS/token ندارند، پس این مسیر عملی است. فقط روی LAN/VPN قابل اعتماد یا با CIDRهای صریح کلاینت باز کن. لاگ با دستگاه مصنوعی `plain <ip>` ثبت می‌شود و قوانین device-specific برای کلاینت ساده معنا ندارد.

### ساختار

```
main.go                فلاغ‌ها/اجرا
store.go               users/devices/rules/logs/ارزیابی/persist/migration
dnsd.go                handler DoH، Bearer/Basic، لاگ
api.go                 REST/session/نقش/validate/health
agent.go               agent DNS -> DoH
policy.go              matching قاعده
web/                   پنل
install.sh             نصب/حذف systemd
deploy/systemd/        نمونه‌ی unit
tools/                 کلاینت‌های تست
dist/                  باینری‌های آماده
Makefile/CI            build/test/CI
```

### نصب روی لینوکس

نیازمند Linux (x86_64/arm64)، sudo/root و systemd. برای ساخت از سورس Go 1.26+ لازم است؛ وگرنه از `dist/` استفاده کنید. `install.sh` با `-f` باینری را انتخاب می‌کند (نه وابسته به execute bit) و با `uname -m` بین amd64/arm64 تفکیک می‌کند؛ اگر زیپ exec را حفظ نکرده باشد با `sudo bash install.sh` اجرا کن.

نصب یک‌خطی از ریلیز (اگر repo/ریلیز public باشد):

```bash
curl -fsSL https://raw.githubusercontent.com/soroushse7o/3EVO-dns/main/install-remote.sh | sudo bash
```

این اسکریپت آخرین ریلیز را برای معمار فعلی دانلود، از زیر می‌کشد و نصب systemd را اجرا می‌کند. برای repo/ریلیز خصوصی، ریلیز را public کن یا با `GITHUB_TOKEN` و دسترسی توکنی نصب کن، یا مسیر clone/دستور زیر را استفاده کن. متغیرهای `GITHUB_REPO`، `GITHUB_VERSION`، `LISTEN` و `UPSTREAM` پشتیبانی می‌شوند.

```bash
cd device-dns-panel
sudo ./install.sh
sudo cat /etc/devdns/admin-password
```

نصب: باینری در `/usr/local/devdns/devdns`، کاربر `devdns`، داده در `/var/lib/devdns/data.json`، رمز ادمین در `/etc/devdns/admin-password` (root:devdns، 0640)، تنظیمات effective در `/etc/devdns/env` (root:devdns، 0640) تا آپگیت بدون متغیرها مقدارها را از دست ندهد، سرویس `devdns.service`. پیش‌فرض روی `127.0.0.1:8080` می‌آید؛ یعنی مستقیم عمومی نیست. برای دسترسی LAN بدون proxy (توصیه نمی‌شود بدون TLS):

```bash
sudo LISTEN=0.0.0.0:8080 ./install.sh
```

اگر داده/ادمین قبلی وجود دارد، فایل رمز اول‌بار اعمال نمی‌شود؛ از پنل > Users > reset password استفاده کنید. پاک‌سازی:

```bash
sudo ./install.sh --uninstall
# با حذف داده/تنظیمات:
sudo ./install.sh --uninstall --purge
```

دستور دستی/فلاغ‌ها در بخش انگلیسی و در `deploy/systemd/devdns.service` هم هست. بکاپ `data.json` را بگیرید؛ برای بازگردانی سرویس را متوقف، فایل را جایگزین، start کنید. نصب/آپگیت: بکاپ بگیرید، باینری/سرویس را جایگزین/ریستارت کنید، `/api/health` و لاگ را بررسی کنید. اگر دیتا و ادمین فعال دارید، رمز فایل اول‌بار نادیده گرفته می‌شود.

### Cloudflare

#### Tunnel (توصیه‌شده؛ پورت ۸۰۸۰ ورودی باز نمی‌شود)

`cloudflared` خروجی می‌سازد و `dns.example.com` را به `http://127.0.0.1:8080` می‌فرستد. پنل و DoH روی همان دامنه‌ی sub. مسیر CLI: `cloudflared tunnel login`، `cloudflared tunnel create devdns`، `cloudflared tunnel route dns devdns dns.example.com`؛ یا از داشبورد Zero Trust > Networks > Tunnels public hostname بسازید. Ingress:

```yaml
ingress:
  - hostname: dns.example.com
    service: http://127.0.0.1:8080
  - service: http_status:404
```

DoH را HTTPS و ترجیحاً POST بفرست؛ کش نکنید. سرور `Cache-Control: no-store` برای `/api/*` و `/dns-query` می‌فرستد؛ در Cloudflare کش/Page Rule را برای host DoH دست نزنید. اگر Bot Fight/WAF چالش کند، hostname DNS را استثنا کنید. 403/502/1016 معمولاً route/WAF/SSL/cache است نه خود Go. Tunnel فقط خروجی دارد؛ پورت ۸۰۸۰ را باز نکنید.

#### DNS-only + Caddy/nginx

Record A/AAAA برای `dns.example.com` به IP سرور؛ یا Cloudflare proxy با SSL/origin درست. Caddy:

```caddyfile
dns.example.com {
  reverse_proxy 127.0.0.1:8080
}
```

Caddy TLS خودکار می‌گیرد. اگر Cloudflare در مسیر است، Full/strict و certificate origin را درست تنظیم کنید؛ ساده‌ترین حالت Tunnel است. فایروال: SSH و (در صورت direct) 80/443؛ با Tunnel پورت ۸۰۸۰ را باز نکنید. تست لایه‌به‌لایه:

```bash
curl -sS -o /dev/null -w '%{http_code}\n' https://dns.example.com/api/health
./tools/dohq/dohq -server https://dns.example.com/dns-query -token '<DEVICE_TOKEN>' -name example.com
```

اگر origin مستقیم کار می‌کند و public نه: route/hostname، SSL، WAF/cache، و پاس شدن `Authorization`/POST را چک کنید.

### کلاینت‌ها

### اندروید / لینوکس / ویندوز

پنل برای هر دستگاه یک platform ثبت می‌کند و در مودال enrollment، URL سرور، device ID و توکن مربوط را نشان می‌دهد. platform فقط metadata است؛ همه از همان endpoint DoH یا agent محلی استفاده می‌کنند.

- **اندروید:** اپی که custom DoH و HTTP Basic auth را پشتیبانی می‌کند (مثلاً AdGuard for Android، بسته به نسخه/تنظیمات). DoH URL، username = device ID، password = device token. اگر اپ فقط یک URL می‌پذیرد، userinfo را به‌عنوان آخرین راه تست کن؛ چون URL در لاگ/هیستوری می‌ماند، فیلدهای جدا ترجیح دارد.
- **لینوکس:** باینری `devdns` لینوکس را روی دستگاه بگذار، agent را اجرا و resolver سیستم را به `127.0.0.1:53` بده:
  ```bash
  ./devdns -agent-only \
    -agent-server https://dns.example.com/dns-query \
    -agent-token DEVICE_TOKEN
  ```
  سپس `systemd-resolved`، `dnsmasq` یا resolver OS را روی `127.0.0.1:53` پیکربندی کن. دو listener روی پورت ۵۳ نباشد. اپ DoH با Basic auth گزینهٔ دیگر است.
- **ویندوز:** `devdns-windows-amd64.exe` را بگذار و agent را به‌صورت scheduled task/service اجرا کن (یا از اپ DoH با Basic auth استفاده کن) و resolver را به `127.0.0.1:53` بده:
  ```powershell
  .\devdns-windows-amd64.exe -agent-only `
    -agent-server https://dns.example.com/dns-query `
    -agent-token DEVICE_TOKEN
  ```
  روی Wi-Fi و تنظیمات VPN/split-tunnel تست کن.
- **iOS:** بخش AdGuard/اپ‌های DoH را ببین؛ پروفایل بومی معمولاً Basic auth ندارد.

#### Agent محلی

```bash
./devdns -agent-only \
  -agent-listen 0.0.0.0:53 \
  -agent-server https://dns.example.com/dns-query \
  -agent-token '<DEVICE_TOKEN>'
```

DNS سیستم/روتر را به agent بدهید (`127.0.0.1` یا IP سرور/LAN). agent کوئری را با token به DoH می‌فرستد و سرور لاگ می‌کند. اگر DoH در دسترس نباشد، DNS fail می‌شود نه اینکه resolver دیگر را بی‌صدا استفاده کند. دو سرویس روی پورت ۵۳ نرانید. تست:

```bash
./tools/dnsq -server 127.0.0.1 -name example.com -type A
```

#### iOS/AdGuard

پروفایل DNS بومی iOS معمولاً هدر/Basic را پشتیبانی نمی‌کند و ۴۰۱ (با `WWW-Authenticate: Basic realm="device-dns"`) یا ۴۰۳ برای دستگاه غیرفعال می‌گیرد. مسیر عملی: اپی مثل AdGuard for iOS که custom DoH با username/password دارد (بسته به نسخه/تنظیمات):

1. DoH: `https://dns.example.com/dns-query`
2. username = device ID (در مودال دستگاه پنل)
3. password = device token
4. اگر اپ فقط یک URL می‌پذیرد و userinfo را به Basic تبدیل می‌کند، می‌توانی روی دستگاه واقعی `https://<device-id>:<token>@dns.example.com/dns-query` را تست کنی؛ این آخرین راه است چون URL/userinfo در لاگ/هیستوری می‌ماند. سرور Basic را می‌پذیرد و توکن را در URL لازم نمی‌داند.
5. تست با دامنه‌ی block‌شده.

روی iOS 27 Split Tunnel، Connectivity Assist می‌تواند برای بعضی کوئری‌ها از تونل خارج شود؛ روی Wi-Fi و دیتای موبایل تست کن. اگر اپ Basic auth را پشتیبانی نمی‌کند، endpoint بدون احراز را باز نکنید؛ کلاینت/اپ با اعتبارنامه یا طراحی دیگری (مثلاً mTLS) لازم است. Fail-closed عمدی است تا resolver باز نماند.

#### بقیه

Desktop/browser: اگر اپ DoH با Basic/Bearer پشتیبانی کند همان URL/اعتبارنامه؛ وگرنه agent. روتر: agent روی روتر/دستیشه‌ی همیشه‌رو + DHCP DNS؛ تست با `dnsq`. هر کلاینت DoH با Basic auth می‌تواند از همان URL استفاده کند.

### قوانین/نقش/فعالیت

- `example.com` = apex + زیردامنه‌ها؛ `*.example.com` = فقط زیردامنه‌ها (apex نه)؛ `*.example.*`/`example.*` = glob با `path.Match`؛ `*` نقطه را هم می‌خورد (عمدی)؛ حروف بزرگ/کوچک مهم نیست؛ regex پشتیبانی نمی‌شود.
- اولویت: device block > device allow > global allow > global block > default policy (allow/block)؛ priority کمتر اولویت بیشتر؛ تساوی زمان ساخت. device allow می‌تواند global block را دور بزند، ولی device block برنده است.
- نمونه: global block `doubleclick.net`؛ device allow همان برای phone (phone resolve، بقیه block)؛ device block + device allow همان دامنه برای phone => block.
- بدون قانون = پیش‌فرض است: allow یا block. برای whitelist-only، default را block کن؛ سپس فقط قوانین صریح allow/proxy/exit/l4 resolve می‌شوند. این حالت برای تست فیلتر سخت هم خوب است.
- نقش: admin همه‌چیز (شما کاربران/رمز)، operator دستگاه/قانون/لاگ نه کاربر، viewer فقط خواندن. ادمین فعال آخر غیرفعال/حذف نمی‌شود. رمز حداقل ۸؛ session ۱۲ ساعت در حافظه، HttpOnly/SameSite=Lax، و در HTTPS Secure؛ ریاستارت جلوی کاربر را خارج می‌کند.
- لاگ ۱۰۰۰ مورد آخر با دامنه/دستگاه/action/upstream/قانون؛ فیلتر دستگاه/action؛ شمارنده‌ها. بکاپ `data.json` شامل لاگ/هش‌هاست؛ محرمانه نگه دارید. تغییرات تنظیمات audit log جدا ندارد (فقط وضعیت فعلی و لاگ کوئری). لاگ‌ها sync می‌شوند؛ برای حجم بالا ممکن است I/O محدودکننده باشد. quota/rate limit per-device نیست.

### امنیت/محدودیت

- token دستگاه secret bearer است؛ گم/هک‌شدگی => Rotate token. token DoH به‌تنهایی نمی‌تواند API پنل را زنگ بزند؛ API با session کاربر محروم است.
- پیش‌فرض allow است، ولی حالت block/whitelist-only هم موجود است. برای allowlist سختگیرانه default را block کن و قوانین allow صریح بگذار؛ در این حالت دامنه‌های بدون قانون NXDOMAIN می‌گیرند.
- DNSSEC/DoT/DoQ upstream/HA/quota/اپ موبایل اختصاصی در این نسخه نیست؛ تک‌نود/JSON. hardening systemd هست، ولی OS/firewall/TLS/Cloudflare مسئول شماست.
- محیط توسعه ویندوز بود؛ باینری لینوکس cross-build و install.sh syntax-check شد، ولی اجرای کامل روی سرور لینوکسی و اپ iOS واقعی را تست کنید.

### عیب‌یابی

- 401/403: token/device ID/دستگاه غیرفعال/اپ که Basic/Bearer را فرستاده نیست؛ URL و فیلدهای اعتبارنامه را چک کنید.
- 404 `/dns-query`: مسیر/هاست/route Cloudflare؛ پنل `/` و DoH `/dns-query` است.
- 502/504/1016 Cloudflare: tunnel/route/SSL/WAF/cache؛ `/api/health` را روی origin و public تست کنید.
- دامنه resolve می‌شود ولی از این سرویس نه: کلاینت/VPN/فیلتر DNS دیگر را استفاده می‌کند؛ پورت ۵۳/agent/تنظیمات OS/روتر.
- NXDOMAIN/block: قانون/لاگ را ببینید؛ اگر allow انتظار داشتید precedence و enabled را چک کنید.
- لاگ بعد از ریاستارت نیست: `-data` یکسان و قابل نوشتن برای کاربر سرویس؛ (نسخه‌های قدیمی‌تر این fix را نداشته‌اند).
- پورت ۵۳ اشغال: resolver متناقض را متوقف/تغییر دهید؛ دو listener روی ۵۳ نرانید.
- TLS: certificate/SNI/SSL mode/forwarding؛ origin و public جدا تست.
- logout بعد از ریاستارت: session در حافظه است (طراحی).

### تست/build

```bash
go test -count=1 ./...
go vet ./...
make build
```

تست‌ها: precedence، Basic/Bearer، نقش‌های API، ادمین آخر، migration، wildcard، و ماندگاری لاگ/شمارنده بعد از reload. CI gofmt/test/vet/build لینوکس را اجرا می‌کند. باینری‌های `dist/devdns-linux-amd64`، `dist/devdns-linux-arm64`، `dist/devdns-windows-amd64.exe` موجودند.

## License

MIT. See `LICENSE`.
