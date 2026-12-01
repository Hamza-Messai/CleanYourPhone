# CleanYourPhone

**أداة مفتوحة المصدر لتنظيف تطبيقات Android وتحليل الخصوصية، مصممة للوكلاء الذكيين أولًا.**

يساعد CleanYourPhone المستخدم على فحص الجهاز وفهم الحزم والصلاحيات ومخاطر الخصوصية، وإعداد خطة تنظيف مفسّرة، ثم مراجعتها والموافقة عليها قبل التنفيذ والتحقق من النتائج.

> **حالة المشروع:** تم دمج المرحلة 2 — ذكاء الجهاز. تشمل المرحلة 3 فحص الصلاحيات وAppOps للقراءة فقط، وقراءة بيانات Manifest والتحقق من توقيع APK وجرد مكوّناته محليًا. لا توجد أوامر تغيّر الجهاز أو محرك تنفيذ.

## المبادئ

- Agent-First مع CLI مستقل وخادم MCP للتكامل مع الوكلاء.
- تشغيل مكتبي على Windows وLinux وmacOS باستخدام Android Platform Tools الرسمي.
- نواة Rust مسؤولة عن الفحص والسياسات والتخطيط والتنفيذ والاستعادة والتدقيق.
- دورة إلزامية: الفحص ← الخطة ← الموافقة ← التنفيذ ← التحقق.
- تشغيل محلي دون Telemetry أو حسابات أو رفع تلقائي للبيانات.
- قاعدة معرفة وملفات أجهزة قابلة للتوسعة المجتمعية دون تعديل النواة.

## النطاق الأولي

- Android 11 / API 30 وما بعده.
- الهواتف والأجهزة اللوحية.
- اتصال USB ADB وWireless Debugging، مع دعم TCP/IP القديم اختياريًا وتحذيريًا.
- إزالة التطبيقات الزائدة وتحليل الخصوصية.
- لا Root، ولا تعديل لقسم النظام، ولا حذف تلقائي لبيانات التطبيقات، ولا تطبيق مرافق للهاتف في البداية.

## الفحص والتحليل

أمر CLI التالي يجري فحصًا للقراءة فقط ويعرض التصنيفات ومقترحًا غير تنفيذي:

```sh
cargo run -p clean-your-phone -- analyze --serial <DEVICE_SERIAL>
```

خادم MCP يوفر أدوات `inspect_package_permissions` و`inspect_package_app_ops` و`analyze_device_packages` للنتيجة نفسها عبر خدمات التطبيق المشتركة. المعرفة المضمنة أولية ومحافظة؛ الحزم المجهولة أو المتعارضة لا تصبح مرشحة للتنظيف.

يمكن فحص صلاحيات حزمة محددة بأمر قراءة فقط:

```sh
cargo run -p clean-your-phone -- permissions --serial <DEVICE_SERIAL> --package <PACKAGE_NAME>
cargo run -p clean-your-phone -- appops --serial <DEVICE_SERIAL> --package <PACKAGE_NAME>
cargo run -p clean-your-phone -- apk-metadata --apk <LOCAL_APK_PATH> --aapt-path <AAPT_PATH>
cargo run -p clean-your-phone -- apk-signature --apk <LOCAL_APK_PATH> --apksigner-path <APKSIGNER_PATH>
```

يعرض الصلاحيات المطلوبة وحالة المنح التي أبلغ عنها Android مع تصنيف محلي للحساسية. وجود الصلاحية أو منحها لا يثبت أن التطبيق استخدمها أو أرسل بيانات.

يمكن قراءة أوضاع AppOps الخاصة بالحزمة بالأمر `appops`، وهو استعلام قراءة فقط يحافظ على قيم Android غير المعروفة دون تفسيرها كدليل على استخدام فعلي. أوضاع AppOps تصف سياسة النظام ولا تثبت الوصول إلى البيانات.

يمكن تحليل بيانات Manifest والتحقق من توقيع ملف APK محلي باستخدام أدوات Android SDK دون اتصال الهاتف أو رفع الملف:

```sh
cargo run -p clean-your-phone -- apk-metadata --apk <LOCAL_APK_PATH> --aapt-path <AAPT_PATH>
cargo run -p clean-your-phone -- apk-signature --apk <LOCAL_APK_PATH> --apksigner-path <APKSIGNER_PATH>
cargo run -p clean-your-phone -- apk-components --apk <LOCAL_APK_PATH> --aapt-path <AAPT_PATH>
```

يعرض `apk-metadata` اسم الحزمة والإصدار ومؤشرات SDK والنشاط الرئيسي والصلاحيات المعلنة وواجهات ABI. يعرض `apk-signature` نتيجة التحقق وبصمات شهادة الموقّع، لكن البصمة وحدها لا تثبت موثوقية الناشر. يجرد `apk-components` الأنشطة والخدمات والمستقبلات ومزوّدي المحتوى، مع قيم exported/enabled المصرّح بها والصلاحية ووجود intent-filter. إذا لم يصرّح Manifest بقيمة، تبقى مجهولة ولا نستنتج القيمة الافتراضية للنظام. لا تشغّل هذه الأوامر التطبيق ولا تتصل بالهاتف ولا ترفع الملف. ملف APK مدخل غير موثوق؛ استخدم نسخًا حديثة وموثوقة من `aapt` و`apksigner`.

## الأمان

التعطيل القابل للعكس هو الخيار الافتراضي عند دعمه. تتطلب إزالة الحزمة للمستخدم أو تغيير الصلاحيات الحساسة موافقة منفصلة وصريحة. لا تُعتبر الحزمة المجهولة آمنة تلقائيًا.

لا يعد المشروع باستعادة بيانات التطبيقات أو جميع إعدادات النظام؛ الاستعادة تقتصر على الحالات التي يمكن قراءتها وإرجاعها فعليًا.

## الوثائق

- [مواصفات المنتج والمعمارية](docs/PROJECT_SPECIFICATION.md)
- [القرارات المعتمدة](docs/DECISIONS.md)
- [نموذج الأمان](docs/SAFETY_MODEL.md)
- [خارطة الطريق](docs/ROADMAP.md)
- [مخطط قاعدة المعرفة](docs/KNOWLEDGE_SCHEMA.md)
- [حالة التنفيذ](docs/IMPLEMENTATION_STATUS.md)
- [تعليمات الوكيل](AGENTS.md)
- [مدخل مهام الوكيل](PROMPT.md)

الترخيص: Apache-2.0.
