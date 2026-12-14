"""Generate the SYNTHETIC bilingual (EN/AR) phishing-vs-legitimate teaching dataset.

Every row is produced from a hand-written template "family" (a scam/benign scenario) with random
slot values and light noise. The `family` column is used as the GROUP in the evaluation so that the
test folds contain scenarios the model has never seen. This is far more honest than a random split,
but the data is still synthetic: it demonstrates the pipeline, not real-world accuracy.

    python scripts/build_dataset.py
"""
import csv
import random
from pathlib import Path

OUT = Path(__file__).resolve().parents[1] / "data" / "phishing_synthetic_v2.csv"
rng = random.Random(2026)

BRANDS = ["PayPal", "Netflix", "Amazon", "Microsoft", "Apple", "Facebook", "Instagram", "WhatsApp", "DHL", "Binance"]
BRANDS_AR = ["بنك مصر", "فودافون كاش", "فوري", "انستاباي", "البنك الأهلي", "اتصالات", "أمازون", "فيسبوك", "واتساب", "البريد المصري"]
CITIES = ["Moscow", "Lagos", "Hanoi", "Dubai", "Berlin", "Cairo", "Jakarta"]
CITIES_AR = ["موسكو", "لاغوس", "هانوي", "دبي", "برلين", "الإسكندرية", "جاكرتا"]
COINS = ["Bitcoin", "USDT", "Ethereum"]
DAYS = ["Monday", "Tuesday", "Thursday", "Friday", "Sunday"]
DAYS_AR = ["الاثنين", "الثلاثاء", "الخميس", "الجمعة", "الأحد"]
SHOPS = ["Carrefour", "Spinneys", "a pharmacy", "Uber", "Noon"]
SHOPS_AR = ["كارفور", "سبينس", "صيدلية", "أوبر", "نون"]
COURSES = ["Calculus II", "Databases", "Networks", "Physics 101"]
COURSES_AR = ["الرياضيات 2", "قواعد البيانات", "الشبكات", "الفيزياء"]
DEVICES = ["Windows laptop", "iPhone", "Android phone", "Chrome on Mac"]
DEVICES_AR = ["لابتوب ويندوز", "آيفون", "هاتف أندرويد", "متصفح كروم"]


def slots():
    return {
        "brand": rng.choice(BRANDS), "brand_ar": rng.choice(BRANDS_AR),
        "city": rng.choice(CITIES), "city_ar": rng.choice(CITIES_AR),
        "coin": rng.choice(COINS), "day": rng.choice(DAYS), "day_ar": rng.choice(DAYS_AR),
        "shop": rng.choice(SHOPS), "shop_ar": rng.choice(SHOPS_AR),
        "course": rng.choice(COURSES), "course_ar": rng.choice(COURSES_AR),
        "device": rng.choice(DEVICES), "device_ar": rng.choice(DEVICES_AR),
        "amount": rng.choice(["$250", "$1,200", "$75", "500 EGP", "3000 EGP", "850"]),
        "amount_ar": rng.choice(["250", "1200", "75", "500", "3000", "850"]),
        "code": str(rng.randint(100000, 999999)), "num": str(rng.randint(10000, 99999)),
        "num4": str(rng.randint(1000, 9999)), "room": rng.choice(["B2", "204", "A-7", "Hall 3"]),
        "time": rng.choice(["9:30", "11:00", "14:15", "18:00", "20:30"]),
        "phone": "+20 10 " + str(rng.randint(1000, 9999)) + " " + str(rng.randint(1000, 9999)),
        "url": rng.choice(["http://secure-login-verify.xyz/a", "https://bit.ly/3xYz12", "http://account-update.top/id=77",
                           "https://paypa1-support.click/login", "http://192.168.4.7/verify", "www.fawry-refund.online/claim"]),
        # The classifier replaces every URL by a placeholder token; urlintel.py scores links separately.
    }


# (label, lang, family, [templates])
FAMILIES = [
    # ------------------------------------------------------------------ English phishing
    ("phishing", "en", "en_suspend", [
        "Your {brand} account has been suspended. Verify your identity within 24 hours: {url}",
        "Notice: unusual activity detected. Your {brand} access will be limited unless you confirm your details now {url}",
        "FINAL WARNING your {brand} account is locked. Restore access immediately {url}"]),
    ("phishing", "en", "en_otp_request", [
        "Hello this is {brand} support. We sent a code to your phone, please reply with it so we can cancel the charge.",
        "Security team here. Read me the 6 digit code you just received to stop the unauthorized login.",
        "To confirm your identity send us the verification code that arrived by SMS."]),
    ("phishing", "en", "en_delivery_fee", [
        "Your parcel is held at customs. Pay a small fee of {amount} to release it: {url}",
        "{brand} delivery failed. Reschedule and pay the redelivery fee {amount} here {url}",
        "Package {num} cannot be delivered, address incomplete. Update your address and pay {amount} {url}"]),
    ("phishing", "en", "en_prize", [
        "Congratulations! You have won {amount} in our weekly draw. Claim your prize within 24 hours {url}",
        "You are today's lucky winner of a free gift card. Click to claim now {url}",
        "WINNER! You were selected for a {amount} reward. Confirm your details to receive it {url}"]),
    ("phishing", "en", "en_invoice", [
        "Please find attached the overdue invoice {num}. Open the file immediately and confirm the payment details.",
        "Payment reminder: invoice {num} is past due. Download the attachment and sign in to review {url}",
        "Your refund of {amount} is pending. Open the attached form and enter your bank details."]),
    ("phishing", "en", "en_job_scam", [
        "Earn {amount} per day working from home, no experience needed. Message us on WhatsApp {phone}",
        "Urgent hiring! Easy online tasks, instant daily pay. Contact {phone} and pay a small registration fee.",
        "We reviewed your CV and selected you for a remote job paying {amount} weekly. Reply with your ID photo."]),
    ("phishing", "en", "en_crypto", [
        "Double your {coin} in 48 hours, guaranteed profit. Send your deposit to our wallet and get double back.",
        "Exclusive {coin} investment group, limited slots. Transfer now to secure your returns {url}",
        "Your {coin} wallet is at risk. Enter your recovery phrase to validate it {url}"]),
    ("phishing", "en", "en_tax_refund", [
        "You are eligible for a tax refund of {amount}. Submit your card details here to receive it {url}",
        "Government notice: unpaid fine detected. Pay now to avoid legal action {url}",
        "Your tax return was approved. Verify your bank account to receive {amount} {url}"]),
    ("phishing", "en", "en_ceo_fraud", [
        "I'm in a meeting and cannot talk. I need a quick favor, buy gift cards and send me the codes. Keep this confidential.",
        "Are you available? I need you to handle a payment today before noon, will explain later. Do not tell anyone.",
        "This is the director. Transfer {amount} to the new supplier account right away and reply when done."]),
    ("phishing", "en", "en_login_alert", [
        "Someone tried to sign in to your {brand} account from {city}. Secure your account now {url}",
        "Unrecognized login detected from {city}. If this was not you, reset your password here {url}",
        "{brand} alert: your password expires today. Keep the same password by logging in {url}"]),
    ("phishing", "en", "en_card_block", [
        "Your bank card has been blocked. Send your card number and PIN to reactivate it.",
        "Dear customer your debit card is deactivated, call us and provide the full card number and CVV to restore it.",
        "Account verification required, reply with your online banking password to avoid closure."]),
    ("phishing", "en", "en_inheritance", [
        "I am a lawyer representing a deceased client with the same surname as you. You inherit {amount}, send your full name and bank account.",
        "Dear friend, I have a confidential business proposal to transfer funds abroad. You will receive a 30 percent commission.",
        "Your lottery ticket won an international prize. Pay the processing fee to receive the funds."]),
    # ------------------------------------------------------------------ English legitimate
    ("legitimate", "en", "en_otp_notice", [
        "Your {brand} verification code is {code}. Do not share this code with anyone.",
        "{code} is your {brand} security code. Never give it to anyone, our staff will not ask for it.",
        "Use code {code} to sign in. It expires in 10 minutes. If you did not request it, ignore this message."]),
    ("legitimate", "en", "en_order_update", [
        "Your order {num} has shipped and will arrive on {day}. Track it in the app.",
        "Good news! Your package {num} is out for delivery today.",
        "Thanks for ordering. Estimated delivery {day}. You can view the order status in your account."]),
    ("legitimate", "en", "en_meeting", [
        "Reminder: team meeting at {time} in room {room}. Agenda attached.",
        "Can we move our call to {day} at {time}? Let me know what works.",
        "Hi all, the project review is scheduled for {day}. Please add your slides to the shared folder."]),
    ("legitimate", "en", "en_receipt", [
        "Thanks for your purchase. Your receipt for {amount} is attached.",
        "Payment received, thank you. Invoice {num} for {amount} has been marked as paid.",
        "Your subscription renewed for {amount}. Manage your plan any time in settings."]),
    ("legitimate", "en", "en_bank_notice", [
        "Your card ending {num4} was used for {amount} at {shop}. If this was not you, call the number on the back of your card.",
        "Your monthly statement is ready. You can view it in the mobile banking app.",
        "Transfer of {amount} to your savings was completed successfully."]),
    ("legitimate", "en", "en_friend", [
        "Hey are we still on for dinner tonight? I'll book a table at {time}.",
        "Happy birthday! Hope you have an amazing day, let's catch up this weekend.",
        "Just got home, traffic was crazy. Did you see the match last night?"]),
    ("legitimate", "en", "en_university", [
        "Your exam schedule for {course} has been posted on the student portal.",
        "Assignment 3 for {course} is due {day}. Office hours are on Tuesday afternoon.",
        "Lecture notes for {course} have been uploaded. Please read chapter 4 before class."]),
    ("legitimate", "en", "en_reset_notice", [
        "You requested a password reset. If you did not request it, you can safely ignore this email.",
        "We noticed a new sign-in to your account on a {device}. If this was you, no action is needed.",
        "Your password was changed successfully. If you made this change, you do not need to do anything."]),
    ("legitimate", "en", "en_invoice_ok", [
        "Invoice {num} for {amount} is due on {day}. Thank you for your business.",
        "Please find the quotation you requested, valid for 30 days. Call us if you have questions.",
        "Your rent receipt for this month is attached. Thank you."]),
    ("legitimate", "en", "en_appointment", [
        "Your appointment is confirmed for {day} at {time}. Reply C to cancel.",
        "Reminder: dentist visit tomorrow at {time}. Please arrive 10 minutes early.",
        "Your table for two is booked for {day} at {time}. See you soon."]),
    ("legitimate", "en", "en_newsletter", [
        "This week's top stories: technology, health and sport. Read the full newsletter in your browser.",
        "New articles are available in your reading list. Unsubscribe any time from your profile.",
        "Our spring collection is here. Enjoy free shipping on orders over {amount} this week."]),
    ("legitimate", "en", "en_security_tip", [
        "Security tip: turn on two-step verification for your accounts. Learn how in the help center.",
        "Reminder from IT: we will never ask for your password by email. Report suspicious messages to the helpdesk.",
        "System maintenance is planned for {day} night. Services may be unavailable for one hour."]),
    # ------------------------------------------------------------------ Arabic phishing
    ("phishing", "ar", "ar_suspend", [
        "تم إيقاف حسابك في {brand_ar} مؤقتاً. برجاء تأكيد بياناتك خلال 24 ساعة عبر الرابط: {url}",
        "حسابك هيتقفل النهاردة لو متأكدتش من بياناتك دلوقتي {url}",
        "تنبيه أخير: سيتم حظر حسابك في {brand_ar}. اضغط هنا لاستعادة الوصول فوراً {url}"]),
    ("phishing", "ar", "ar_otp_request", [
        "معاك خدمة عملاء {brand_ar}. وصلك كود على موبايلك، ابعتهولي دلوقتي عشان نلغي العملية.",
        "فريق الأمان يتواصل معك. أرسل لنا رمز التحقق المكون من 6 أرقام الذي وصلك لإيقاف الدخول غير المصرح به.",
        "عشان نأكد هويتك ابعت الكود اللي جالك في رسالة SMS."]),
    ("phishing", "ar", "ar_delivery", [
        "شحنتك متوقفة في الجمارك. ادفع رسوم {amount_ar} جنيه لتسليمها: {url}",
        "تعذر توصيل الطرد رقم {num}. حدّث عنوانك وادفع رسوم إعادة التوصيل {url}",
        "طلبك من {brand_ar} لم يصل. ادفع {amount_ar} جنيه مصاريف شحن وسيتم التسليم {url}"]),
    ("phishing", "ar", "ar_prize", [
        "مبروك! ربحت {amount_ar} جنيه في السحب الأسبوعي. اضغط هنا لاستلام الجائزة {url}",
        "أنت الفائز المحظوظ اليوم بهدية مجانية. سجّل بياناتك الآن لاستلامها {url}",
        "تهانينا تم اختيارك للفوز بجائزة قيمتها {amount_ar} جنيه. أكد بياناتك البنكية {url}"]),
    ("phishing", "ar", "ar_wallet", [
        "محفظتك {brand_ar} هتتوقف. حدّث بياناتك فوراً {url}",
        "تم تقييد محفظتك الإلكترونية. أدخل الرقم السري ورمز التحقق لإعادة التفعيل {url}",
        "عاجل: خدمة المحفظة ستتوقف خلال ساعات إذا لم تقم بتأكيد رقمك القومي {url}"]),
    ("phishing", "ar", "ar_job", [
        "فرصة عمل من البيت بدخل {amount_ar} جنيه يومياً بدون خبرة. تواصل واتساب {phone}",
        "مطلوب موظفين فوراً، مهام بسيطة أونلاين والدفع يومي. حوّل رسوم تسجيل بسيطة وابعت رقم {phone}",
        "تم قبول سيرتك الذاتية في وظيفة عن بعد براتب {amount_ar} جنيه أسبوعياً. أرسل صورة بطاقتك."]),
    ("phishing", "ar", "ar_crypto", [
        "ضاعف أرباحك من {coin} خلال 48 ساعة بضمان كامل. حوّل المبلغ للمحفظة التالية.",
        "مجموعة استثمار حصرية في {coin} والأماكن محدودة. حوّل الآن لتضمن عوائدك {url}",
        "محفظتك الرقمية في خطر، أدخل عبارة الاسترداد للتحقق منها {url}"]),
    ("phishing", "ar", "ar_ceo_fraud", [
        "أنا في اجتماع ومحتاج خدمة ضرورية. اشتري كروت شحن وابعتلي الأكواد ومتقولش لحد.",
        "معاك المدير. حوّل {amount_ar} جنيه لحساب المورد الجديد حالاً وردّ عليا لما تخلص. الموضوع سري.",
        "هل أنت متاح؟ أحتاجك تنفذ دفعة عاجلة قبل الظهر وسأشرح لاحقاً. لا تخبر أحداً."]),
    ("phishing", "ar", "ar_login_alert", [
        "تم رصد محاولة دخول مشبوهة على حسابك من {city_ar}. أمّن حسابك الآن {url}",
        "تسجيل دخول غير معروف من {city_ar}. إذا لم تكن أنت أعد تعيين كلمة المرور من هنا {url}",
        "تنبيه من {brand_ar}: كلمة المرور الخاصة بك ستنتهي اليوم. سجّل الدخول للاحتفاظ بها {url}"]),
    ("phishing", "ar", "ar_card_block", [
        "بطاقتك البنكية تم إيقافها. أرسل رقم البطاقة والرقم السري لإعادة التفعيل.",
        "عميلنا العزيز تم تعطيل بطاقتك، اتصل بنا وزودنا برقم البطاقة كاملاً والـ CVV لإعادتها.",
        "مطلوب توثيق الحساب، أرسل كلمة مرور الإنترنت البنكي لتجنب إغلاق حسابك."]),
    ("phishing", "ar", "ar_invoice", [
        "مرفق فاتورة متأخرة رقم {num}. افتح الملف فوراً وأكد بيانات الدفع.",
        "تذكير بالدفع: الفاتورة {num} متأخرة. حمّل الملف المرفق وسجّل الدخول للمراجعة {url}",
        "مبلغ مسترد {amount_ar} جنيه في انتظارك. افتح النموذج المرفق وأدخل بياناتك البنكية."]),
    ("phishing", "ar", "ar_gov_fine", [
        "يوجد مبلغ مسترد لك من مصلحة الضرائب. أدخل بيانات بطاقتك لاستلامه {url}",
        "إشعار حكومي: لديك مخالفة مرورية غير مسددة. ادفع الآن لتجنب الإجراءات القانونية {url}",
        "تمت الموافقة على دعمك النقدي. أكد حسابك البنكي لاستلام {amount_ar} جنيه {url}"]),
    # ------------------------------------------------------------------ Arabic legitimate
    ("legitimate", "ar", "ar_otp_notice", [
        "رمز التحقق الخاص بك في {brand_ar} هو {code}. لا تشاركه مع أي شخص.",
        "{code} هو رمز الأمان الخاص بك. لا تعطه لأي أحد حتى موظفينا لن يطلبوه منك.",
        "استخدم الرمز {code} لتسجيل الدخول. ينتهي خلال 10 دقائق. إذا لم تطلبه تجاهل الرسالة."]),
    ("legitimate", "ar", "ar_order", [
        "تم شحن طلبك رقم {num} وسيصل يوم {day_ar}. يمكنك تتبعه من التطبيق.",
        "أخبار سارة! طلبك رقم {num} خرج للتوصيل اليوم.",
        "شكراً لطلبك. موعد التسليم المتوقع {day_ar}. يمكنك متابعة حالة الطلب من حسابك."]),
    ("legitimate", "ar", "ar_meeting", [
        "تذكير: اجتماع الفريق الساعة {time} في قاعة {room}. جدول الأعمال مرفق.",
        "ينفع نأجل المكالمة ليوم {day_ar} الساعة {time}؟ قولي المناسب لك.",
        "أهلاً بالجميع، مراجعة المشروع يوم {day_ar}. من فضلكم ارفعوا العروض على المجلد المشترك."]),
    ("legitimate", "ar", "ar_receipt", [
        "شكراً لشرائك. إيصال بقيمة {amount_ar} جنيه مرفق.",
        "تم استلام الدفع، شكراً لك. الفاتورة رقم {num} بقيمة {amount_ar} جنيه تم سدادها.",
        "تم تجديد اشتراكك بمبلغ {amount_ar} جنيه. يمكنك إدارة باقتك في أي وقت من الإعدادات."]),
    ("legitimate", "ar", "ar_bank_notice", [
        "تم استخدام بطاقتك المنتهية بـ {num4} بمبلغ {amount_ar} جنيه في {shop_ar}. إذا لم تكن أنت اتصل بالرقم المكتوب خلف البطاقة.",
        "كشف حسابك الشهري جاهز. يمكنك الاطلاع عليه من تطبيق البنك.",
        "تم تحويل {amount_ar} جنيه إلى حساب التوفير الخاص بك بنجاح."]),
    ("legitimate", "ar", "ar_friend", [
        "ازيك؟ هنتقابل النهاردة ولا لأ؟ هحجز ترابيزة الساعة {time}",
        "كل سنة وانت طيب! تعالى الجمعة عندنا على الغدا",
        "وصلت البيت دلوقتي، الزحمة كانت رهيبة. شفت ماتش إمبارح؟"]),
    ("legitimate", "ar", "ar_university", [
        "تم نشر جدول امتحانات {course_ar} على بوابة الطلاب.",
        "تسليم التكليف الثالث في {course_ar} يوم {day_ar}. الساعات المكتبية الثلاثاء بعد الظهر.",
        "تم رفع ملخص محاضرات {course_ar}. برجاء قراءة الفصل الرابع قبل المحاضرة."]),
    ("legitimate", "ar", "ar_reset_notice", [
        "طلبت إعادة تعيين كلمة المرور. إذا لم تطلب ذلك تجاهل هذه الرسالة.",
        "تم تسجيل دخول جديد لحسابك من {device_ar}. إذا كنت أنت فلا حاجة لأي إجراء.",
        "تم تغيير كلمة المرور بنجاح. إذا كنت أنت من قام بذلك فلا داعي لفعل شيء."]),
    ("legitimate", "ar", "ar_invoice_ok", [
        "فاتورة رقم {num} بقيمة {amount_ar} جنيه مستحقة السداد يوم {day_ar}. شكراً لتعاملكم معنا.",
        "مرفق عرض السعر المطلوب وهو ساري لمدة 30 يوماً. اتصل بنا لو عندك أي استفسار.",
        "إيصال إيجار هذا الشهر مرفق. شكراً لك."]),
    ("legitimate", "ar", "ar_appointment", [
        "تم تأكيد موعدك يوم {day_ar} الساعة {time}. للإلغاء أرسل C.",
        "تذكير: زيارة الطبيب غداً الساعة {time}. برجاء الحضور قبل الموعد بعشر دقائق.",
        "تم حجز طاولة لشخصين يوم {day_ar} الساعة {time}. بانتظارك."]),
    ("legitimate", "ar", "ar_newsletter", [
        "أهم أخبار الأسبوع: تقنية وصحة ورياضة. اقرأ النشرة كاملة في المتصفح.",
        "مقالات جديدة في قائمة قراءتك. يمكنك إلغاء الاشتراك في أي وقت من ملفك الشخصي.",
        "تشكيلة الربيع وصلت. شحن مجاني للطلبات فوق {amount_ar} جنيه هذا الأسبوع."]),
    ("legitimate", "ar", "ar_security_tip", [
        "نصيحة أمان: فعّل التحقق بخطوتين لحساباتك. تعرف على الطريقة في مركز المساعدة.",
        "تذكير من قسم تقنية المعلومات: لن نطلب كلمة مرورك عبر البريد أبداً. بلّغ عن أي رسالة مشبوهة.",
        "ستتم صيانة النظام ليلة {day_ar}. قد تتوقف الخدمات لمدة ساعة."]),
    # ------------------------------------------------------------------ extra families (added for diversity)
    ("phishing", "en", "en_tech_support", [
        "WARNING: your computer is infected with 3 viruses. Call this number now and allow remote access to remove them {phone}",
        "Microsoft technician here. We detected hackers on your PC, install the support app and give us the access code.",
        "Your device was hacked. Do not turn it off, call {phone} immediately."]),
    ("phishing", "en", "en_social_dm", [
        "OMG is this you in this video?? {url}",
        "Hi dear, I saw your profile and I want to be your friend. Please click my private photos {url}",
        "You have been tagged in a post that violates our rules. Appeal here within 24 hours {url}"]),
    ("phishing", "en", "en_subscription", [
        "Your {brand} subscription payment failed. Update your billing information within 48 hours to avoid cancellation {url}",
        "We could not process your last payment. Re-enter your card number to keep your membership {url}",
        "Auto-renewal charge of {amount} will be taken today. If you do not recognize it, cancel here and confirm your card {url}"]),
    ("legitimate", "en", "en_work_request", [
        "Please review the attached report and send me your feedback by {day}.",
        "Could you share the updated budget sheet before the {time} meeting? Thanks.",
        "Hi, I have uploaded the draft to the team folder. Tell me if anything needs changing."]),
    ("legitimate", "en", "en_promo", [
        "20 percent off today only. Use code SAVE20 at checkout. Unsubscribe any time.",
        "New arrivals are in store this week. Show this message at the counter for a free coffee.",
        "Thanks for being a member! Your points balance is 1200. See rewards in the app."]),
    ("legitimate", "en", "en_bill", [
        "Your electricity bill for this month is {amount}. You can pay through the official app or at any branch.",
        "Your internet package renews on {day}. No action is needed if you want to continue.",
        "Water bill ready: {amount}. Due on {day}. Thank you."]),
    ("phishing", "ar", "ar_tech_support", [
        "تحذير: جهازك مصاب بـ 3 فيروسات. اتصل بالرقم الآن واسمح بالتحكم عن بعد لإزالتها {phone}",
        "فني مايكروسوفت معك. اكتشفنا اختراق في جهازك، حمّل تطبيق الدعم وأعطنا كود الدخول.",
        "تم اختراق جهازك. لا تقم بإغلاقه واتصل على {phone} فوراً."]),
    ("phishing", "ar", "ar_social_dm", [
        "ده انت في الفيديو ده؟؟ {url}",
        "أهلاً يا غالي شفت بروفايلك وحابب نتعرف. اضغط على صوري الخاصة {url}",
        "تم الإشارة إليك في منشور مخالف. قدّم اعتراضك خلال 24 ساعة من هنا {url}"]),
    ("phishing", "ar", "ar_subscription", [
        "فشلت عملية دفع اشتراكك في {brand_ar}. حدّث بيانات الفوترة خلال 48 ساعة لتجنب الإلغاء {url}",
        "لم نتمكن من معالجة آخر دفعة. أعد إدخال رقم بطاقتك للحفاظ على عضويتك {url}",
        "سيتم خصم {amount_ar} جنيه اليوم تجديداً تلقائياً. إذا لم تعرف هذه العملية ألغِها وأكد بطاقتك من هنا {url}"]),
    ("legitimate", "ar", "ar_work_request", [
        "من فضلك راجع التقرير المرفق وابعتلي ملاحظاتك قبل يوم {day_ar}.",
        "ممكن تشاركني ملف الميزانية المحدث قبل اجتماع الساعة {time}؟ شكراً.",
        "أهلاً، رفعت المسودة على مجلد الفريق. قولي لو فيه أي تعديل."]),
    ("legitimate", "ar", "ar_promo", [
        "خصم 20 بالمئة اليوم فقط. استخدم الكود SAVE20 عند الدفع. يمكنك إلغاء الاشتراك في أي وقت.",
        "وصلت منتجات جديدة في الفرع هذا الأسبوع. اعرض هذه الرسالة على الكاشير واحصل على قهوة مجانية.",
        "شكراً لانضمامك لبرنامج العضوية! رصيد نقاطك 1200. شاهد المكافآت في التطبيق."]),
    ("legitimate", "ar", "ar_bill", [
        "فاتورة الكهرباء لهذا الشهر {amount_ar} جنيه. يمكنك الدفع من التطبيق الرسمي أو أي فرع.",
        "باقة الإنترنت الخاصة بك تتجدد يوم {day_ar}. لا حاجة لأي إجراء إذا أردت الاستمرار.",
        "فاتورة المياه جاهزة: {amount_ar} جنيه. تاريخ الاستحقاق {day_ar}. شكراً لك."]),
]

PER_FAMILY = 45
LEGIT_URL_TEMPLATES = ["{t} https://www.example.com/help", "{t} Details: https://example.org/info"]


def noisy(text: str) -> str:
    r = rng.random()
    if r < 0.08:
        text = text.upper() if text.isascii() else text
    elif r < 0.16:
        text = text.lower()
    if rng.random() < 0.10:
        text += rng.choice([" !!", " 🙏", " ...", " ✔"])
    if rng.random() < 0.06 and text.isascii():
        text = text.replace("o", "0", 1).replace("i", "1", 1)
    return text


def build():
    rows = []
    for label, lang, family, templates in FAMILIES:
        for _ in range(PER_FAMILY):
            t = rng.choice(templates)
            s = slots()
            if label == "legitimate" and "{url}" not in t and rng.random() < 0.18:
                t = rng.choice(LEGIT_URL_TEMPLATES).format(t=t)
            text = noisy(t.format(**s))
            rows.append({"text": text, "label": label, "lang": lang, "family": family})
    rng.shuffle(rows)
    return rows


if __name__ == "__main__":
    data = build()
    OUT.parent.mkdir(exist_ok=True)
    with OUT.open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=["text", "label", "lang", "family"])
        w.writeheader()
        w.writerows(data)
    print(f"Wrote {len(data)} rows to {OUT}")
