# PEGASUS — مركز دفاعي لاستخبارات سجلات UAV

النسخة دي بتستقبل ملف سجلات يدويًا، تحفظه في Elasticsearch، وتفحصه **قواعد كشف منشأة داخل Elastic Security/Kibana**. Ollama اختياري لشرح التنبيه. لا يوجد اتصال مباشر بالدرون ولا مولّد يسجل أحداثًا من عنده.

## ما الذي تكشفه القواعد؟

عند بدء `detector` يحاول تسجيل عشر قواعد KQL في Kibana: ست قواعد لمؤشرات من telemetry بعد توحيد أسماء الحقول (فشل GPS integrity، قفزة موقع كبيرة، ضعف الإشارة، فقد الرابط، أمر تحكم غير مصرح، وتجاوز geofence)، وأربع قواعد benchmark تبحث عن تصنيف الهجوم المنشور DoS أو Replay أو Evil Twin أو FDI. راجعها في Kibana من **Security → Detection rules (SIEM)**، والتنبيهات المطابقة من **Security → Alerts**.

هذه قواعد أولية؛ أي تطابق يعني «راجع السجل» ولا يثبت أن مهاجمًا تدخل. قواعد benchmark تعتمد صراحة على عمود ground-truth في مجموعة البيانات لتتحقق أن Elastic أنشأ التنبيه. ليست برهانًا على اكتشاف هجوم غير معروف. وقواعد telemetry تحتاج سجلًا يحتوي الحقول الدلالية المناسبة؛ ملف PCAP أو CSV خام لا يتحول تلقائيًا إلى telemetry للطيران.

## البيانات المرفقة

`frontend/samples/uav-testbed-sample.jsonl` عينة من 72 سجلًا منشورًا من منصة بحثية لاختبار UAV، موزعة بالتساوي على benign وDoS وDoS attack وReplay وevil_twin وFDI. هي بيانات حقيقية من ذلك الاختبار البحثي، **وليست من درونك**. المصدر وطريقة الاستخراج والترخيص موثقة في `datasets/SOURCE.md` و`datasets/LICENSE`. ملف CSV الأصلي موجود في `datasets/Dataset_T-ITS.csv`.

## التشغيل على Windows

1. شغّل Docker Desktop وانتظر حتى تظهر حالة **Engine running**. افتح PowerShell داخل مجلد المشروع.
2. شغّل:

   ```powershell
   .\start.ps1
   ```

   أول تشغيل قد ينزّل عدة صور ويستغرق وقتًا. السكريبت ينشئ كلمة مرور محلية في `.env` تلقائيًا ويبدأ Elasticsearch وKibana وواجهة PEGASUS.
3. افتح `http://localhost:8080` للواجهة العربية، أو `http://localhost:5601` لـKibana. تسجيل Kibana: المستخدم `elastic` وكلمة المرور في `.env`.
4. من الواجهة افتح **استيراد سجلّات**، نزّل العينة البحثية أو اختر JSON/JSONL/CSV خاصًا بك، ثم اضغط **استورد وافحص في Elastic**.
5. انتظر دورة القواعد (حتى دقيقة)، ثم افتح **مركز التنبيهات** في PEGASUS أو **Security → Alerts** في Kibana. لو الحالة تقول إن قواعد Elastic غير جاهزة، افحص:

   ```powershell
   docker compose ps
   docker compose logs --tail 100 detector kibana
   ```

6. لإيقاف الخدمات مع الاحتفاظ بالبيانات: `docker compose down`. لمسح بيانات المختبر نهائيًا أيضًا: `docker compose down -v`.

الحد الأعلى للرفع 10 MB و5000 سجل. الحقول المسطحة أو المتداخلة المقبولة موضحة في قسم الاستيراد أدناه. يحتفظ النظام بالسجل الأصلي داخل `raw` للمراجعة. لا ترفع أسرارًا أو بيانات شخصية.

## الحقول التي تطابق قواعد telemetry

يمكن أن يحتوي JSON سجلًا بالشكل التالي (هذا **مثال على صيغة الحقول فقط**، وليس تسجيلًا من درون حقيقية):

```json
{"drone_id":"UAV-01","timestamp":"2026-11-26T12:00:00Z","gps":{"integrity_ok":false},"signal":{"strength":18},"link":{"connected":true},"control":{"command_authorized":true},"geofence":{"breached":false}}
```

أو أسماء مسطحة مثل `gps_integrity_ok`, `gps_jump_m`, `signal_strength`, `signal_jammed`, `link_quality`, `link_connected`, `command_authorized`, و`geofence_breached`. سجل CSV الخام مثل ملف بيانات الشبكة لا يحتوي بالضرورة هذه الحقول، لذا تطابقه قواعد التصنيفات فقط إذا كان معه label المصدر الصحيح.

## Ollama اختياري

بعد تشغيل الخدمات الأساسية:

```powershell
docker compose --profile ai up -d ollama
docker compose exec ollama ollama pull llama3.2:3b
```

تحليل Ollama يشرح التنبيه ولا ينشئ قاعدة الكشف. يتم يدويًا من زر التحليل في التنبيه. إنشاء التقارير يتطلب ذاكرة ووقتًا إضافيين.

## الموارد والحدود

- التكلفة: صفر لتشغيل المختبر محليًا، مع استهلاك مساحة وكهرباء الجهاز والإنترنت لتنزيل صور Docker والبيانات والنموذج عند اختياره.
- يوصى بذاكرة 8 GB لتشغيل Elastic وKibana فقط، و16 GB أو أكثر إذا شغّلت Ollama. اترك قرابة 10 GB مساحة فارغة.
- Elasticsearch/Kibana عقدة محلية واحدة لأغراض التعلم، وليست نشرًا عالي التوافر أو مراقبة إنتاجية.
- صحة كشف درون بعينها تتطلب سجلات فعلية من جهازها/محطتها، وفهم مخططها، وتقييم القواعد على بيانات ممثلة. لا يمكن ضمان كشف كل الهجمات أو صحة 100%.
- الاتصال محلي على `127.0.0.1`. لا تعرض المنافذ على الإنترنت.

## استكشاف الأخطاء

- **Docker CLI is missing / daemon unavailable:** افتح Docker Desktop وانتظر Engine running، ثم أغلق PowerShell وافتح نافذة جديدة وأعد `.\start.ps1`.
- **Elasticsearch لا يبدأ:** راجع `docker compose logs elasticsearch` وتأكد من توفر الذاكرة. إذا أشار الخطأ إلى `vm.max_map_count`، حدّث WSL2 واضبط هذا الحد في إعداد WSL.
- **قواعد Elastic غير جاهزة:** راجع `docker compose logs detector kibana`. يتطلب محرك Security اتصال TLS مع Elasticsearch ومفتاح التشفير الموجود في إعداد Kibana؛ هذه الإعدادات مضمنة في Compose.
- **فشل certificates أو extract-certificates:** أعد `.\start.ps1` بعد تحديث الملفات؛ ملفات الشهادات تُجهز بخدمات Compose منفصلة، ولا تمسح volume البيانات.
- **فشل setup بالرمز 77:** هذه مشكلة قراءة شهادة CA في curl. النسخة الحالية تجعل شهادة CA قابلة للقراءة وتشغّل خطوة الإعداد بصلاحية root داخل الحاوية المؤقتة.
- **لا توجد تنبيهات:** تأكد أولًا أن الاستيراد اكتمل، انتظر حتى دقيقة، ثم راجع حالة القواعد والتنبيهات في Kibana.
- `.env` يحتوي كلمة مرور المختبر؛ احتفظ به محليًا ولا تشاركه.


