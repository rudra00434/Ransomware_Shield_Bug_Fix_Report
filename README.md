# Ransomware_Shield_Bug_Fix_Report
Bug Report on Ransomware Shield Project 
- Detected Multiple broken endpoints and broken Setup 
## What needs fixing, most serious first
- The ML model has never seen a real file. train_model.py generates its samples from distributions you typed in, so the 99.96% precision only shows the model can separate your own two made-up groups. Retrain on a real dataset such as EMBER, and remove that number from the README and your resume until then.
- The YARA engine is empty on a fresh clone. yara_rules/ is in .gitignore and was never committed, so 25% of the score is always zero. For a new file that VirusTotal doesn't know, the maximum score is 0.65, so it can never be rated CRITICAL.
- Text scoring can't tell a threat from documentation. A fake ransom note scored 0.41 (MEDIUM), and a harmless password-manager README scored 0.38 (also MEDIUM). On the good side, 94 legitimate Windows binaries gave no ML false positives (90 CLEAN, 4 LOW).
- Beaconing detection raises false alarms. It records an IP every time you poll, so one ordinary long-lived connection looks perfectly periodic. I got a HIGH alert with exactly this case. Record only new connections.
Anyone can access sensitive data. The network WebSocket, scan results and PDF reports need no login, and IDs are sequential. The network monitor exposes process names and usernames. Deduplication can also return another user's scan job.
- Setup is broken.
docker-compose.yml expects Dockerfiles that don't exist.
It passes Postgres variables, but the settings use SQLite.
python-magic-bin has no Linux build.
- The honeyfile trap only warns. It doesn't stop the process or restore files, and process identification will often miss a fast writer. The ARP check also parses only Windows-style output.
- There are no tests, and DEBUG=True, a fallback secret key and open CORS are the defaults.
Is it solving a real problem?

Not yet. Ransomware doesn't wait for you to upload it to a website, and the network monitor watches the server, not the visitor's computer. The README promises endpoint protection and mitigation, but the code does manual scanning and alerting.


