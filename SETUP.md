# WiFi Scanner लगाने का तरीका

यह app एक network के सारे connected devices, उनका IP / MAC, और उनके
connect / disconnect का इतिहास दिखाता है।

## सबसे ज़रूरी बात: scanner कहाँ चलेगा

Scanner **उसी office के network के अंदर** किसी computer पर चलना चाहिए जिसे देखना है।
यह computer हमेशा चालू रहे (mini PC, Raspberry Pi, पुराना laptop या Mac)।

**VPS / cloud server से office का WiFi scan नहीं हो सकता।** VPS को office के
devices दिखते ही नहीं।

> किसी client के network पर लगाने से पहले उनकी **लिखित अनुमति** लें। यह app बताता
> है कि कौन सा device कब office में था, इसलिए वहाँ के लोगों को भी इसकी जानकारी होनी चाहिए।

## Install (Linux या Mac)

1. Project folder उस computer पर copy करें:
   ```bash
   git clone https://github.com/MukeshSuman/MS-WIFI-RAY.git
   cd MS-WIFI-RAY
   ```
2. Setup चलाएँ (`sudo` के बिना):
   ```bash
   ./setup.sh
   ```
3. Password एक बार डालें। बस।

Script password को `.env` में रखती है, app को service बनाकर चालू करती है, और
browser में खोलने का address बताती है।

- **Linux:** computer चालू होते ही app अपने-आप चलता है।
- **Mac:** user के **login होने पर** चलता है। Mac को sleep में न जाने दें।

## रोज़ के काम

| काम | Command |
|---|---|
| चल रहा है या नहीं | `./setup.sh status` |
| Error / log देखना | `./setup.sh logs` |
| Restart | `./setup.sh restart` |
| Password बदलना | `./setup.sh password` फिर `./setup.sh restart` |
| बंद करना | `./setup.sh stop` |
| Service हटाना (data रहता है) | `./setup.sh uninstall` |
| नया version लगाना | `git pull` फिर `./setup.sh restart` |

## Settings (`.env`)

सारी settings एक ही file `.env` में हैं। बदलने के बाद `./setup.sh restart` करें।

| नाम | मतलब |
|---|---|
| `WIFI_ADMIN_USER`, `WIFI_ADMIN_PASSWORD` | Login |
| `WIFI_SESSION_DAYS` | कितने दिन login बना रहे (default 30) |
| `PORT` | Dashboard का port (default 8765) |
| `WIFI_HOST` | `127.0.0.1` करने पर सिर्फ़ उसी computer से खुलेगा |
| `WIFI_SUBNET` | गलत network scan हो तो भरें, जैसे `192.168.1.0/24` |
| `WIFI_UNLOCK_CODE` | छुपे panel का code, हर client के लिए बदलें |
| `WIFI_REPORT_URL` | खाली रखें तो data बाहर नहीं जाता |

`.env` में password सादे text में होता है (file सिर्फ़ आपका user पढ़ सकता है)।
इसे git में commit न करें और किसी को न भेजें।

## हर deploy पर password बदल रहा हो

Password न दिया जाए तो app खुद बनाकर `/data` folder में रखता है। Deploy पर नया
container बनता है, वह folder मिट जाता है, और password नया बन जाता है।

हल: deploy platform की **Environment Variables** में ये एक बार डालें:

```
WIFI_ADMIN_PASSWORD=अपना-पक्का-password
WIFI_SESSION_SECRET=लंबी-random-string
```

Random string बनाने के लिए: `openssl rand -hex 32`

और platform में `/data` पर **persistent volume (storage)** जोड़ें। इसके बिना हर
deploy पर history और device के नाम भी मिट जाएँगे। (`docker compose` में यह volume
पहले से है।)

## Office के बाहर से देखना

Router पर port forward करके इसे internet पर **न खोलें**। Login सादे HTTP पर होता है।

VPN use करें, जैसे Tailscale या WireGuard: office वाले computer और अपने phone/laptop
दोनों पर लगाएँ, फिर `http://<VPN वाला IP>:8765` खोलें।

VPS पर central dashboard (कई offices की list एक जगह) **अभी नहीं बना है**।
Server reports ले सकता है, पर page पर उन्हें दिखाता नहीं।

## Docker (सिर्फ़ Linux)

```bash
./setup.sh configure          # password एक बार
docker compose up -d --build
docker compose logs -f
```

Mac और Windows पर Docker से WiFi के devices नहीं दिखते।

## Windows

`setup.sh` Windows पर नहीं चलती, और Windows पर यह setup test नहीं हुआ है।
`.env.example` को `.env` नाम से copy करें, password भरें, फिर:

```bat
py wifi_scanner.py --web
```

## Backup

Data `data/` folder में रहता है (पुराने install में project folder में ही)।
Backup में वह data और `.env` रखें।

## दिक्कत हो तो

| लक्षण | हल |
|---|---|
| MAC की जगह `?` (Mac पर) | `/usr/bin/python3` से चलाएँ (`setup.sh` यही करती है)। System Settings → Privacy & Security → Local Network भी देखें |
| "Port पर पहले से कुछ चल रहा है" | पुराना server बंद करें (`Ctrl+C`), या `.env` में `PORT` बदलें |
| दूसरे device से page नहीं खुलता | Firewall में port खोलें (Ubuntu: `sudo ufw allow 8765/tcp`), `WIFI_HOST` `0.0.0.0` हो |
| Devices नहीं दिखते | Computer उसी WiFi/LAN पर हो। Guest WiFi में अक्सर devices एक-दूसरे को नहीं देख पाते |
| WiFi के नाम की जगह `192.168.1.0/24` | System ने नाम छुपाया है या computer LAN cable पर है। Scan पर असर नहीं |
