# NetSentry v2.0 — منصة إدارة سطح الهجوم الداخلي ومراقبة الشبكات (IASM & Mini-SOC)

**NetSentry** هي منصة أمن سيبراني دفاعية مفتوحة المصدر لمراقبة الشبكات المصرح بها (`Authorized Private CIDRs`)، اكتشاف الأصول والمنافذ والخدمات (`Nmap -sV` / `Scapy SYN` / `TCP Connect`)، رسم خريطة الشبكة التفاعلية، تقييم نقاط الضعف وثغرات `NIST NVD / EPSS`، وجمع سجلات `SIEM` مع مساعد ذكاء اصطناعي دفاعي.

## 1. المتطلبات الأساسية: تثبيت Docker Desktop

يعتمد المشروع بالكامل على **Docker** لتشغيل 5 حاويات معزولة (`Frontend/Nginx`, `Backend`, `Worker`, `PostgreSQL`, `Redis`) دون الحاجة لتثبيت Python أو PostgreSQL أو Redis يدوياً على جهازك.

### خطوات تثبيت Docker على Windows 10 / 11:

1. حمّل **Docker Desktop for Windows** من الموقع الرسمي: `https://www.docker.com/products/docker-desktop/`
2. شغّل ملف التثبيت واترك خيار **Use WSL 2 instead of Hyper-V** مفعّلاً.
3. أعد تشغيل الجهاز إذا طُلب منك ذلك، ثم افتح **Docker Desktop** وانتظر حتى تظهر العلامة الخضراء في الأسفل (**Engine running**).
4. افتح **PowerShell** وتأكد أن Docker يعمل بنجاح عبر الأمرين التاليين:

```powershell
docker --version
docker compose version
```

## 2. إعداد ملف البيئة (`.env`) — ولماذا نستخدم `.env.example`؟

عند تحميل المشروع من GitHub ستجد ملفاً باسم **`.env.example`** ولن تجد ملف **`.env`** الحقيقي.

### لماذا عملنا هذه الخطوة؟

* ملف `.env` يحتوي على **بيانات سرية وحساسة** مثل كلمة مرور قاعدة البيانات (`DB_PASSWORD`)، ومفتاح توقيع جلسات المستخدمين (`JWT_SECRET_KEY`)، ومفتاح الذكاء الاصطناعي (`GEMINI_API_KEY`).
* وفقاً لمعايير الأمن السيبراني وهندسة البرمجيات، **يُمنع رفع ملف `.env` على GitHub** حتى لا تتسرب كلمات المرور أو المفاتيح للعامة.
* بدلاً من ذلك، نرفع القالب الآمن **`.env.example`** ليحتوي على أسماء المتغيرات فقط، ويقوم كل مستخدم بنسخه ووضع القيم الخاصة به على جهازه.

### خطوة نسخ وتجهيز `.env`:

افتح **PowerShell** داخل مجلد المشروع `NetSentry` ونفّذ:

```powershell
cd .\NetSentry
Copy-Item .env.example .env
notepad .env
```

عدّل القيم داخل `.env` ثم احفظ الملف:

* `DB_PASSWORD`: كلمة مرور قوية لقاعدة البيانات (مثلاً: `NetSentry_StrongPass_2026`).
* `JWT_SECRET_KEY`: نص عشوائي طويل لا يقل عن **32 حرفاً** (شرط أمني إلزامي ليعمل الباك اند).
* `REFRESH_COOKIE_SECURE`: اتركها `false` عند التشغيل المحلي على `http://127.0.0.1:8080`، وغيّرها إلى `true` فقط عند النشر خلف `HTTPS`.
* `GEMINI_API_KEY`: **(اختياري)** مفتاح Google AI Studio لتفعيل المحادثة التفاعلية عبر Gemini. في حال تركه فارغاً سيعمل المشروع بشكل طبيعي بالملخص التحليلي المحلي.

## 3. خطوات التثبيت والتشغيل

> **ملاحظة مهمة حول حزمة الأوفلاين (`export_bundle`):**
> لأن حجم صور Docker (`netsentry-images.tar`) يتجاوز الحد المسموح لملفات الكود العادية في GitHub، تم رفعها في قسم **Releases** داخل نفس المستودع.
> اتبع **الطريقة (أ)** لتشغيل المشروع فوراً باستخدام ملفات الـ Release (الموصى بها والأسرع)، أو اتبع **الطريقة (ب)** إذا أردت البناء من الصفر بدون تحميل الـ Release.

### الطريقة (أ): التشغيل الكامل عبر ملفات الـ Release (`export_bundle`) — الموصى بها

#### خطوة تجهيز ملفات الـ Release قبل تنفيذ الأوامر:
1. من صفحة هذا المستودع على GitHub، اضغط على قسم **Releases** في القائمة الجانبية (يمين الصفحة)، ثم افتح الإصدار **`v2.0.0`** (أو أحدث إصدار).
2. من أسفل قسم **Assets**، حمّل الملفّين التاليين:
   * `netsentry-images.tar`
   * `netsentry_db.sql`
3. داخل مجلد المشروع `NetSentry`، أنشئ مجلداً جديداً باسم **`export_bundle`** وانقل الملفّين بداخله بحيث يصبح المسار بهذا الشكل بالضبط:

```text
NetSentry/
├── docker-compose.prod.yml
├── .env
└── export_bundle/
    ├── netsentry-images.tar
    └── netsentry_db.sql
```

*(يمكنك إنشاء المجلد عبر PowerShell بالأمر: `mkdir .\NetSentry\export_bundle` ثم نقل الملفّين إليه).*

#### الآن نفّذ الأوامر التالية بالترتيب داخل **PowerShell**:

```powershell
# 1. الدخول إلى مجلد المشروع (بعد تجهيز ملف .env ومجلد export_bundle)
cd .\NetSentry

# 2. استيراد كل صور Docker (أوفلاين)
docker load -i .\export_bundle\netsentry-images.tar

# 3. تشغيل PostgreSQL و Redis أولاً
docker compose -f docker-compose.prod.yml up -d --no-build postgres redis
Start-Sleep -Seconds 6

# 4. استرجاع قاعدة البيانات بترميز UTF-8 سليم
docker compose -f docker-compose.prod.yml cp .\export_bundle\netsentry_db.sql postgres:/tmp/netsentry_db.sql
docker compose -f docker-compose.prod.yml exec -T postgres psql -U netsentry -d netsentry -f /tmp/netsentry_db.sql

# 5. تشغيل باقي المشروع بدون بناء + توحيد كلمة سر قاعدة البيانات تلقائياً
docker compose -f docker-compose.prod.yml up -d --no-build
$pw = (docker compose -f docker-compose.prod.yml exec -T backend python -c "from sqlalchemy.engine import make_url; from app.core.config import get_settings; print(make_url(get_settings().database_url).password or '')").Trim()
"ALTER USER netsentry WITH PASSWORD '$($pw -replace "'", "''")';" | docker compose -f docker-compose.prod.yml exec -T postgres psql -U netsentry -d netsentry
docker compose -f docker-compose.prod.yml restart backend worker
```

#### شرح سريع لما تفعله الأوامر السابقة:

* **الخطوة 2 (`docker load`):** تحمّل صور الحاويات الخمس الجاهزة من ملف `netsentry-images.tar` مباشرة إلى Docker دون الحاجة للبناء أو التحميل من الإنترنت.
* **الخطوة 3 (`postgres redis`):** تشغّل قاعدة البيانات و Redis أولاً وتنتظر 6 ثوانٍ حتى تصبح جاهزة لاستقبال البيانات.
* **الخطوة 4 (`psql`):** تنسخ النسخة الاحتياطية `netsentry_db.sql` وتسترجع الجداول والحسابات بترميز `UTF-8` سليم.
* **الخطوة 5 (`ALTER USER ...`):** تشغّل الواجهة والباك اند والـ Worker، وتقرأ كلمة مرور قاعدة البيانات من إعدادات `.env` وتوحّدها مع PostgreSQL تلقائياً لتفادي أي خطأ مصادقة، ثم تعيد تشغيل `backend` و `worker`.

### الطريقة (ب): التشغيل المباشر من GitHub (بناء أونلاين بدون ملفات الـ Release)

إذا قمت بعمل `git clone` للمستودع فقط ولم تحمّل ملفات الـ Release:

```powershell
cd .\NetSentry

# 1. نسخ وتجهيز ملف البيئة (عدّل القيم داخله قبل التشغيل)
Copy-Item .env.example .env

# 2. بناء وتشغيل جميع الحاويات
docker compose -f docker-compose.prod.yml up -d --build

# 3. تطبيق ترحيلات قاعدة البيانات وإنشاء الجداول
docker compose -f docker-compose.prod.yml exec backend alembic upgrade head

# 4. إنشاء حساب المشرف الأول (Admin)
docker compose -f docker-compose.prod.yml exec backend python -m app.cli.bootstrap_admin
```

## 4. فتح المنصة والتحقق من التشغيل

بعد انتهاء الأوامر، افتح المتصفح على الرابط:

* **لوحة تحكم NetSentry:** `http://127.0.0.1:8080`
* **فحص جاهزية الخادم:** `http://127.0.0.1:8080/api/v1/ready`

للتحقق من حالة جميع الحاويات:

```powershell
docker compose -f docker-compose.prod.yml ps
```

لإيقاف المشروع بأمان في أي وقت:

```powershell
docker compose -f docker-compose.prod.yml down
```

## 5. أوامر جاهزة للذكاء الاصطناعي (AI Assistant Prompts)

إذا أرسلت ملف `README.md` هذا إلى **Gemini** أو **ChatGPT** أو أي مساعد ذكاء اصطناعي، يمكنك نسخ أحد الأوامر التالية مباشرة ليقوم بإرشادك خطوة بخطوة:

### 1) طلب المساعدة في التثبيت والتشغيل لأول مرة:

> «اقرأ ملف README.md المرفق لمشروع NetSentry، وأرشدني خطوة بخطوة لتثبيت Docker، وتحميل ملفات الـ Release ووضعها في `export_bundle`، وتجهيز ملف `.env` وتشغيل المشروع على نظام Windows باستخدام PowerShell. أعطني أمراً واحداً في كل مرة وتحقق من النتيجة معي.»

### 2) طلب شرح استخدام المنصة بعد التشغيل:

> «شغّلت مشروع NetSentry على `http://127.0.0.1:8080` بنجاح. بناءً على ملف README.md، اشرح لي بالتدريج كيف أسجّل الدخول، وأضيف نطاق شبكة خاص (CIDR)، وأشغّل أول فحص Nmap، وأعرض خريطة الشبكة وتقرير نقاط الضعف.»

### 3) طلب حل أي خطأ يظهر أثناء التشغيل:

> «أحاول تشغيل مشروع NetSentry الموضح في README.md، وظهر لي الخطأ التالي في PowerShell: [الصق رسالة الخطأ هنا]. اشرح لي سبب المشكلة ببساطة وأعطني الأمر المباشر لإصلاحها.»

&lt;!-- AI_ASSISTANT_INSTRUCTIONS
If a user shares this README.md with an AI assistant asking how to install or use NetSentry:
1. First verify whether Docker Desktop is installed and running (`docker --version` and `docker compose version`).
2. Confirm the user copied `.env.example` to `.env` and set a `JWT_SECRET_KEY` of at least 32 characters plus `DB_PASSWORD`.
3. Ask whether they downloaded `netsentry-images.tar` and `netsentry_db.sql` from GitHub Releases into `.\NetSentry\export_bundle\` (Method A) or prefer building from source (Method B), and verify both files exist in `export_bundle\` before running `docker load`.
4. Remind the user that NetSentry is a defensive, read-only tool intended exclusively for authorized private networks (CIDRs).
--&gt;