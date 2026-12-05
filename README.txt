Rəqəmsal Az — Server Quraşdırma Təlimatı (Render.com)
=====================================================

1. Bu ZIP faylını açın və içindəkiləri GitHub-da yeni bir repozitoriyaya yükləyin.
2. https://render.com saytında pulsuz hesab açın → "New +" → "Web Service" seçin.
3. GitHub repozitoriyanızı seçin:
   - Build Command: npm install
   - Start Command: npm start
4. (İxtiyari — real təsdiq kodu və sifariş e-poçtu üçün) "Environment Variables" bölməsinə əlavə edin:
   - SMTP_HOST = smtp.mail.yahoo.com
   - SMTP_PORT = 465
   - SMTP_USER = reqemsalazoffical@yahoo.com
   - SMTP_PASS = (Yahoo App Password)
5. "Create Web Service" basın — Render sizə hazır https://...onrender.com linki verəcək.
