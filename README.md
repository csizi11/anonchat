# AnonChat

## Helyi futtatás (Node.js 22.9+)
    npm install
    cp .env.example .env    # írd át a jelszót és a SECRET-et
    npm start               # http://localhost:3000
Az adminfiók az ADMIN_USER / ADMIN_PASS alapján jön létre (ha még nincs). Lépj be vele: megjelenik a Moderáció gomb.
Teszteléshez nyiss egy normál és egy privát ablakot.

## Ingyenes kitelepítés: Render + Turso
1. turso.tech: hozz létre adatbázist, másold ki az URL-t és a tokent.
2. Töltsd fel a mappát egy GitHub-tárolóba (.env NÉLKÜL).
3. render.com: New > Web Service. Build: `npm install`, Start: `npm start`, csomag: Free.
4. Környezeti változók: ADMIN_USER, ADMIN_PASS, SECRET, NODE_ENV=production, TRUST_PROXY=1, DATABASE_URL, DATABASE_TOKEN.

Az ingyenes Render szolgáltatás 15 perc tétlenség után elalszik (ébredés kb. 1 perc), a helyi fájljai elvesznek, ezért kell a Turso.

## Korlátok és teendők nyilvános indulás előtt
- Egyetlen szerverpéldányra készült (az online lista a memóriában van).
- A 18+ csak önbevallás. Nincs automatikus tartalomszűrés: legyen aktív moderátor.
- A kitiltás IP-alapú része 24 órás, és közös hálózaton mást is érinthet.
- Írj saját adatkezelési tájékoztatót (üzemeltető, elérhetőség, GDPR), és ellenőrizd jogásszal.
