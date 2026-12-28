# AegisIP Sentinel

تطبيق Windows أولي لمراقبة اتصالات TCP المحلية، تقييم مؤشرات المخاطر، وتسجيل القرارات مع سجل تدقيق محمي بـ HMAC. الواجهة مبنية بـ WPF على .NET 10 LTS، وتوجد أهداف بناء `win-x64` و`win-x86`.

## ADR / ملخص القرارات المعمارية

- **مصدر الثقة:** خدمة Windows هي الحد الأمني؛ قاعدة SQLite ومفتاح DPAPI المركزيان تحت `%ProgramData%\AegisIP`، ولا تفتح واجهة WPF قاعدة الخدمة مباشرة.
- **IPC:** Named Pipe محلي بإصدار بروتوكول متفاوض عليه، وفحص SID/PID/Session، وحد أقصى للإطار، ومهل اتصال/طلب. لا يعاد إرسال أمر متغير الحالة تلقائياً بعد timeout لأن نتيجة الطلب قد تكون غير مؤكدة.
- **التخزين:** WAL مع `synchronous=FULL` و`foreign_keys=ON` وcheckpoint عند الإغلاق الطبيعي. استرداد WAL بعد الانقطاع القسري يعتمد على آلية SQLite عند الفتح التالي؛ اختبار قتل العملية مطلوب داخل VM.
- **الأسرار:** DPAPI `LocalMachine` يحمي مفتاح HMAC عند السكون، بينما عزل الحسابات يعتمد على ACL لـ `SYSTEM` و`Administrators`؛ نطاق Machine وحده لا يمنع مستخدماً محلياً من فك البيانات إذا استطاع قراءة الملف.
- **TTL والجدار:** تحفظ أوقات انتهاء UTC للاستعادة بعد إعادة التشغيل، ويستخدم deadline monotonic أثناء عمر الخدمة لتفادي تغيّر ساعة النظام. `Dry-Run` يظل الافتراضي؛ لا تفعّل التنفيذ الحي قبل قبول VM.
- **حدود الإثبات:** أي تعديل أمني أو سكربت مختبر موسوم `[Draft / Needs Local Verification]` حتى اجتياز اختبار Windows حي. لا تُعد نتائج build/unit tests دليلاً على تشغيل الخدمة أو قواعد الجدار.

## المنفذ حالياً

- معمارية واجهة MVVM تحت `src/AegisIP.App`: نماذج العرض في `ViewModels/`، شاشات الدخول والقيادة في `Views/`، عناصر الواجهة في `Controls/`، لوحة الألوان في `Themes/`، وعميل IPC المعزول في `Services/ServicePipeClient.cs`. لا يفتح عميل WPF قاعدة SQLite أو مجلد `%ProgramData%\AegisIP`.

- `AegisIP.Core`: قواعد كشف حتمية، تتبع IP محدود السعة، تقييم مخاطر، allowlist لـ CIDR، قاطع دائرة، وإعادة تشغيل تاريخية لمقارنة العتبات.
- مجموعة قيم السياسة الافتراضية مثبتة بمرجع SHA-256؛ تتحقق الخدمة منه عند البدء وترفض التشغيل إذا تغيّر خط الأساس دون تحديث مرجع مراجَع.
- `AegisIP.Service`: خدمة Windows تستطلع جدول اتصالات TCP كل ثانيتين، وتستخدم وضع Dry-Run افتراضياً.
- `AegisIP.App`: لوحة WPF محلية، تسجيل دخول للمشرف والمستخدم، معاينة اتصالات، تصنيف أحداث، ومحاكاة تغييرات السياسة.
- `AegisIP.Storage`: قاعدة SQLite مركزية مع WAL وسجل HMAC؛ كلمات المرور محفوظة باستخدام PBKDF2 وملح عشوائي، ومفتاح السجل محمي بـ DPAPI بنطاق الجهاز.
- إدارة حسابات: المشرف الأول يُنشأ عند التشغيل الأول؛ ويمكنه إنشاء حسابات مستخدمين ومنح صلاحيات عرض اللوحة، تصنيف الأحداث، إدارة الجدار الناري، واعتماد السياسة. حسابات المشرفين القديمة تُرحّل كحسابات مشرفين.
- `AegisIP.Ipc`: عميل وخادم Named Pipe برسائل مؤطرة وحد أقصى للحجم، ومصافحة بروتوكول v1، وACL للمضيف المحلي؛ تعيد الخدمة فحص SID/PID/Session لكل طلب، ويتحقق العميل من عملية الخدمة العاملة كـ LocalSystem في الجلسة صفر. طلبات IPC لها مهلة 30 ثانية؛ بعد timeout يُغلق الاتصال ويُطلب من المستخدم إعادة الاتصال والتحقق من النتيجة قبل إعادة الأمر.
- الخدمة هي مرجع الهوية والتفويض: تعيد تحميل الحساب والصلاحيات من التخزين وتتحقق منها لكل عملية، بما فيها إدارة الحسابات والسياسات والجدار الناري. إنشاء المشرف الأول يتطلب جلسة Windows بصلاحيات مسؤول.
- قاعدة الخدمة ومفتاحها في `%ProgramData%\AegisIP`، مع DACL محمية وفحص ACL لكل المجلدات والملفات لـ `SYSTEM` وAdministrators. WAL يستخدم `FULL` وcheckpoint عند الإغلاق الطبيعي؛ SQLite يعيد تشغيل WAL عند فتح القاعدة بعد توقف قسري. واجهة WPF لا تفتح قاعدة SQLite أو مجلد بيانات الخدمة؛ الاتصال يتم حصراً عبر `AegisIP.Ipc`. قاعدة الملف الشخصي المحلية القديمة لا تُقرأ أو تُدمج.
- تغييرات المستخدمين والصلاحيات والسياسات ووضع Dry-Run تُسجل في سلسلة التدقيق.
- واجهة WPF منظمة باستخدام MVVM، مع لوحة ألوان داكنة وتبديل RTL/LTR؛ عند قفل/تبديل جلسة Windows تُغلق قناة IPC وتطلب مصادقة جديدة بعد العودة. هذا السلوك يحتاج اختباراً تفاعلياً على Windows.
- قواعد TTL المحفوظة تستعيد الوقت المتبقي من UTC عند بدء الخدمة، ثم تعتمد deadline monotonic أثناء تشغيلها. تنفيذ COM والاستعادة بعد إعادة التشغيل غير مثبتين حياً بعد.

## البناء والتحقق

يحدد `global.json` إصدار .NET SDK المطلوب وهو `10.0.404`، ويستخدم إنشاء المثبّت Inno Setup 6.7.3. يستهدف مشروعا التطبيق والخدمة `net10.0-windows10.0.19041.0`؛ ولا توجد قيمة `SupportedOSPlatformVersion` مقدارها `10.0.17763.0` في `Directory.Build.props`. حد التشغيل الفعلي الذي يفرضه التطبيق والخدمة والمثبّت هو Windows 10 build 19044 (21H2) أو أحدث، أو Windows 11 build 22621 (22H2) أو أحدث. تُبنى نسخة x86 لـ Windows 10 32-bit، ونسخة x64 لـ Windows 10/11 64-bit. Windows 11 لا يوفر إصداراً 32-bit.

في آخر تحقق محلي موثق، اجتازت اختبارات الوحدة 36/36، ونجح بناء Release بلا تحذيرات أو أخطاء، كما نجح نشر التطبيق والخدمة لـ `win-x64` و`win-x86`. لا تثبت هذه النتائج قبول التثبيت أو تشغيل الخدمة على Windows حي.

للتثبيت دون الاعتماد على وجود Runtime مسبقاً، انشر التطبيق والخدمة self-contained:

```powershell
dotnet test .\AegisIP.sln
dotnet publish .\src\AegisIP.App\AegisIP.App.csproj -c Release -r win-x64 --self-contained true
dotnet publish .\src\AegisIP.Service\AegisIP.Service.csproj -c Release -r win-x64 --self-contained true
dotnet publish .\src\AegisIP.App\AegisIP.App.csproj -c Release -r win-x86 --self-contained true
dotnet publish .\src\AegisIP.Service\AegisIP.Service.csproj -c Release -r win-x86 --self-contained true
```

لبناء حزم `Setup.exe` بعد تثبيت Inno Setup 6.7.3؛ ينشئ السكربت `SHA256SUMS.txt` تلقائياً للحزم التي بناها. يمكن تحديد مجلد مستقل حتى لا تُستبدل مخرجات سابقة:

```powershell
.\installer\Build-Installer.ps1 -Version 1.0.0 -BuildDirectory 'D:\AegisIP-Setup\payload' -OutputDirectory 'D:\AegisIP-Setup\dist'
.\installer\Verify-InstallerChecksums.ps1 -Directory 'D:\AegisIP-Setup\dist'
```

ينشئ GitHub Actions حزمتي x64 وx86 عند الدفع إلى `main` أو فتح Pull Request إليها أو تشغيل `workflow_dispatch`، ويرفع الحزم مع `SHA256SUMS.txt` كـ Artifact لمدة 30 يوماً. عند دفع وسم مثل `v1.2.3` يستخدم الإصدار نفسه للمُثبّت.

للتحقق محلياً من Artifact بعد تنزيله وفكّه، شغّل `.\installer\Verify-InstallerChecksums.ps1 -Directory <مسار-المجلد>`.

## حدود مهمة قبل الاستخدام الإنتاجي

- حزم التثبيت: حزمة CI #3 (`52026059357`) محفوظة في `D:\AegisIP-verify\artifacts\CI-52026059357`، وتحقق `Verify-InstallerChecksums.ps1` من بصمتي مثبّتي `win-x64` و`win-x86`. هذا يثبت سلامة الملفات فقط، ولا يثبت دورة التثبيت أو الترقية أو الإزالة أو تشغيل الخدمة على نظام Windows ضيف.
- القبول الحي ما زال معلقاً: لم تُختبر المصافحة بين WPF والخدمة في Session 0، ولا ACL/DPAPI تحت حسابات مقيدة، ولا استعادة SQLite WAL وTTL بعد إنهاء قسري أو إعادة تشغيل، ولا دورة الترقية والإزالة داخل VMs معزولة. أبقِ `Dry-Run` مفعلاً حتى اجتياز هذه الاختبارات؛ لا تختبر الجدار الناري الحي على المضيف.
- .NET 10 هو خط LTS المستخدم حالياً. الحد الأدنى التقني للـ Windows لا يضمن استمرار تلقي النظام تحديثات أمنية: انتهى دعم إصدارات Windows 10 العادية (بما فيها Home/Pro وEnterprise/Education 22H2) في 14 أكتوبر 2025، كما انتهى دعم Windows 11 22H2. للاستخدام الأمني الفعلي استخدم إصدار Windows ما زال مدعوماً من Microsoft؛ Windows 10 يقتصر على إصدارات LTSC التي ما زالت ضمن دورة دعمها. راجع [دورة دعم Windows 10](https://learn.microsoft.com/en-us/lifecycle/products/windows-10-home-and-pro)، [دورة دعم Windows 11](https://learn.microsoft.com/en-us/lifecycle/products/windows-11-home-and-pro)، و[إصدارات Windows المدعومة لـ .NET](https://learn.microsoft.com/en-us/dotnet/core/install/windows).
- أُنفذ عميل/خادم Named Pipe والتفويض في الخدمة، لكن لم يُختبر بعد سيناريو التشغيل الكامل على Windows مع خدمة مثبتة. مهلة اتصال غير مسجل الدخول 30 ثانية، و10 دقائق للجلسة المسجلة.
- المصافحة الجديدة ومهلة طلب 30 ثانية وفحص SID/PID/Session لكل طلب لم تُختبر بعد مع الخدمة المثبتة؛ timeout لا يؤدي إلى إعادة محاولة تلقائية لتجنب تكرار أوامر غير idempotent.
- اسم المشرف الأول `Admin` مفروض داخل الخدمة عند التهيئة الأولى، وكلمة المرور يختارها المشغّل ولا توجد كلمة مرور افتراضية مضمّنة؛ تُخزن الخدمة مشتق PBKDF2 بملح عشوائي وتسجل إنشاء الحساب في سجل التدقيق. تذكّر الواجهة بتغييرها قبل استخدام الإنتاج.
- يستخدم التطبيق والخدمة سجل الخدمة المركزي ومفتاح DPAPI نفسه؛ تُؤرشف قاعدة الملف الشخصي القديمة دون دمجها أو اعتبارها جزءاً من سلسلة الثقة الجديدة.
- مستشعر الاتصالات الحالي يقرأ جدول TCP عبر IP Helper لـ IPv4؛ لا يوجد التقاط حزم، محلل IDS، مراقبة UDP/IPv6 مكتملة، أو مراقبة دخول Windows.
- يوجد زر يفتح خريطة Kaspersky كمرجع خارجي فقط؛ لا توجد تغذية خريطة أو استخبارات تهديدات داخلية، ولا نموذج ذكاء اصطناعي مدرّب. زر `AI System Monitor` يشغّل قواعد توصية محلية حتمية على لقطة الخدمة، ولا يرسل البيانات أو يغير الجدار الناري.
- دورة قواعد الجدار الناري تحفظ `event_id` و`expires_at` وحالة `Pending/Active` في SQLite، وتستعيد القواعد السارية وتحذف المنتهية واليتيمة عند بدء الخدمة، مع تراجع يدوي، وحدود معدل/عدد، وحماية loopback والبوابة والمنافذ الإدارية. يظل Dry-Run افتراضياً؛ تفعيل التنفيذ الحي ممنوع قبل نجاح المصالحة. تعديلات TTL monotonic ومسارات COM موسومة `[Draft / Needs Local Verification]` حتى اختبارها على VM معزولة.
- أضيف `installer\New-HyperVAcceptanceLab.ps1` لإنشاء شبكة Private وثلاث VMs، و`installer\New-CleanBaselineCheckpoints.ps1` لالتقاط baseline بعد تثبيت Windows يدوياً. كلاهما `[Draft / Needs Local Verification]` ولم يُنفّذ؛ يتطلبان وسائط مرخصة وحقوق Hyper-V.
- شاشتا الدخول والقيادة والقائمة وعناوين جدول الأحداث ورسائل IPC تدعم تبديل AR/EN فورياً مع RTL/LTR، ويُحفظ الاختيار في `%LocalAppData%\AegisIP\user-preferences.json` خارج بيانات الخدمة. نافذة إدارة المستخدمين المستقلة لا تزال غير مترجمة بالكامل؛ كما أن عناصر التنقل الخاصة بسجل تدقيق مستقل وإدارة قواعد TTL والإعدادات ليست شاشات منفذة بعد.

## خطة تحقق محلية وقبول حي

تحقق البناء والاختبارات دون تثبيت الخدمة:

```powershell
dotnet restore .\AegisIP.sln --locked-mode
dotnet test .\AegisIP.sln --no-restore
dotnet build .\AegisIP.sln --no-restore --configuration Release
.\installer\Build-Installer.ps1 -Version 1.0.0
.\installer\Verify-InstallerChecksums.ps1 -Directory .\installer\dist
```

بعد إعداد VM معزولة ولقطة `Clean-Baseline`، تحقّق يدوياً من الخدمة وACL:

```powershell
sc.exe query AegisIPSentinel
Get-CimInstance Win32_Service -Filter "Name='AegisIPSentinel'" | Select-Object Name, StartName, State, ProcessId
icacls "$env:ProgramData\AegisIP"
Get-VM
Get-VMSnapshot -VMName 'AegisIP-Win10-x86'
```

لا تشغّل اختبار الجدار الحي على المضيف. سكربتا Hyper-V جديدان غير مجرّبين؛ راجع محتواهما ووسائط الإدخال قبل استخدامهما.

**الحالة:** نموذج أولي قابل للبناء والاختبار، وليس بعد منتجاً أمنياً إنتاجياً أو مُثبّتاً جاهزاً للتوزيع.
