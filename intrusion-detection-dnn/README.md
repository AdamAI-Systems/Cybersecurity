# Network Anomaly Detection (Packet Sniffing + DNN Classifier) – Scapy + PyTorch

## فكرة المشروع
هذا المشروع يطبّق خط أنابيب (Pipeline) للكشف عن **الشذوذ/الهجمات في حركة الشبكة** (Network Anomaly / Intrusion Detection) عبر مرحلتين:

1) **جمع الخصائص من الشبكة مباشرة** عبر التقاط الحزم (Packet Sniffing) باستخدام `scapy` ثم حساب خصائص (Features) على مستوى الجلسات وتصديرها إلى CSV.
2) **تصنيف البيانات** باستخدام نموذج شبكة عصبية عميقة (DNN) بـ PyTorch لتحديد:
   - `normal`
   - `anomaly`

## الملفات
- `load_data.py`
  - يلتقط حزم الشبكة ويستخرج 15 خاصية ويصدرها إلى `network_analysis_final.csv`.
- `tr.py`
  - نسخة مشابهة لالتقاط الحزم والتصدير (يكتب إلى `network_analys.csv`).
- `main.py`
  - يشغّل الاستدلال (Inference): يحمّل `mymodel.pth` ثم يقرأ `network_analysis_final.csv` ويطبع التوقعات.
- `t.py`
  - سكربت استدلال مشابه لكن يتوقع ملفات/أوزان مختلفة (`dnn_end_model.pth`, `network_analysis1.csv`).
- `mymodel.pth`
  - أوزان نموذج PyTorch المُدرّب.
- `network_analysis_final.csv`
  - عينة/نتيجة جاهزة من الخصائص المُستخرجة (input للاستدلال).
- `prastoin.pptx`
  - عرض/مادة للمشروع.

## الخصائص (Features)
الخصائص التي يتم تصديرها وتحليلها (15 feature) تشمل:
- `src_bytes`, `dst_bytes`
- `protocol_type`, `service`, `flag`
- `logged_in`
- خصائص معدلات/إحصائيات session مثل: `count`, `same_srv_rate`, `diff_srv_rate`, `serror_rate`, ...

هذه تشبه خصائص مستخدمة في مشاريع IDS الكلاسيكية (على نمط KDD-style features).

## كيف يعمل الكود

### 1) جمع البيانات من الشبكة (Sniffing)
الملفات: `load_data.py` أو `tr.py`
- يعرض واجهات الشبكة المتاحة (`get_if_list`) ثم يطلب منك اختيار رقم الواجهة.
- يلتقط حتى:
  - `MAX_PACKETS = 100`
  - أو `MAX_DURATION = 60` ثانية
- لكل حزمة IP، يحاول تحديد:
  - بروتوكول TCP/UDP
  - خدمة (في `load_data.py` يتم تحويل رقم المنفذ لاسم خدمة عبر `socket.getservbyport`)
  - وإحصائيات على مستوى جلسة `(src_ip, dst_ip)`
- ثم يكتب ملف CSV.

مخرجات التصدير:
- `load_data.py` يكتب: `network_analysis_final.csv`
- `tr.py` يكتب: `network_analys.csv`

### 2) الاستدلال بالنموذج (Inference)
الملف: `main.py`
- يعرّف نموذج `DNNModel` (Fully Connected) مع:
  - BatchNorm
  - Dropout
  - ReLU
- يحمّل الأوزان من `mymodel.pth`.
- يقرأ CSV (`network_analysis_final.csv`).
- يقوم بـ:
  - ترميز الأعمدة النصية (`protocol_type`, `service`, `flag`) باستخدام `LabelEncoder`.
  - تطبيع القيم باستخدام `MinMaxScaler`.
- يمرر البيانات للنموذج ثم يطبع:
  - `predicted_classes`
  - ثم يحوّلها إلى `['normal','anomaly']`.

## التشغيل

### تشغيل جمع البيانات (اختياري)
على جهازك المحلي (وليس Colab):
1) شغّل:
   - `python load_data.py`
2) اختر واجهة الشبكة.
3) انتظر حتى ينتهي الالتقاط ثم سيظهر CSV.

### تشغيل الاستدلال على CSV جاهز
1) تأكد من وجود:
- `mymodel.pth`
- `network_analysis_final.csv`
2) شغّل:
- `python main.py`

## متطلبات وتشغيل على Windows
- `scapy` يتطلب صلاحيات مناسبة لالتقاط الحزم.
  - غالبًا تحتاج تشغيل الطرفية كـ Administrator.
  - وقد تحتاج Npcap مثبت.
- بقية السكربتات (الاستدلال) تعتمد على:
  - `torch`, `pandas`, `scikit-learn`

## ملاحظات مهمة
- في `main.py` يتم عمل `fit_transform` للـ`LabelEncoder` و `MinMaxScaler` على بيانات الاختبار نفسها (وليس باستخدام encoders/scaler محفوظين من التدريب). هذا قد يسبب اختلاف عن التدريب إذا كان ترتيب الفئات أو نطاق القيم مختلف.

## اقتراح اسم مجلد أوضح
الاسم الحالي `DeepL` غير معبّر عن محتوى المشروع. أسماء مقترحة:
- `network-anomaly-detection-pytorch`
- `ids-packet-sniffing-scapy-dnn`
- `intrusion-detection-dnn`
