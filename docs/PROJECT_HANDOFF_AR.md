# دليل تسليم المشروع وتشغيله

## المتطلبات
- Windows 10/11 أو Linux
- Python 3.10 أو أحدث
- اتصال إنترنت أول مرة لتثبيت الحزم

## التشغيل على Windows PowerShell
```powershell
cd VIP_Shield_Graduation_Project
py -m venv .venv
.venv\Scripts\Activate.ps1
py -m pip install --upgrade pip
py -m pip install -r requirements.txt
py -m uvicorn app.main:app --reload
```
افتح `http://127.0.0.1:8000` للواجهة و`http://127.0.0.1:8000/docs` لتوثيق API.

## الاختبارات
```powershell
py -m pytest -q
```

## قبل العرض
1. شغّل الاختبارات وسجّل النتيجة الفعلية.
2. شغّل التطبيق وتأكد من الصفحة الرئيسية و`/api/health`.
3. استخدم بيانات Demo فقط في العرض.
4. لا تدخل كلمات مرور أو OTP أو بيانات شخصية حقيقية.
5. وضّح أن بيانات النموذج الحالية اصطناعية وأن التكاملات الخارجية محاكاة/محدودة.

## ملفات مهمة
- `docs/ARCHITECTURE.md`: بنية النظام.
- `docs/THREAT_MODEL.md`: التهديدات والحدود.
- `docs/REAL_DATA_PROTOCOL.md`: بروتوكول البيانات المرخصة والتقييم.
- `docs/AI_MODEL.md`: وصف النموذج والتقييم.
- `docs/USER_GUIDE.md`: دليل المستخدم.
