"""Apaga por completo um dominio (target + subdominios + jobs concluidos +
ficheiros de scan em disco) para recomecar do zero.

Correr dentro do container, com o dashboard sem job ativo para o dominio:
    docker cp resetar_dominio_completo.py subscraper:/app/recon_data/
    docker exec -w /app subscraper python3 recon_data/resetar_dominio_completo.py ebury.com
"""
import shutil
import sys
from pathlib import Path

sys.path.insert(0, "/app")
import main as m

if len(sys.argv) != 2:
    print("Uso: python3 resetar_dominio_completo.py <dominio>")
    sys.exit(1)

DOMAIN = sys.argv[1].strip().lower()

m.init_database()
db = m.get_db()

# Linha em "targets" apaga-se em cascata para "subdomains" (FOREIGN KEY ... ON DELETE CASCADE)
cur = db.execute("DELETE FROM targets WHERE domain = ?", (DOMAIN,))
targets_removed = cur.rowcount
db.execute("DELETE FROM completed_jobs WHERE domain = ?", (DOMAIN,))
db.commit()
m.invalidate_state_cache()
print(f"Base de dados: {targets_removed} registo(s) de target removido(s) (subdominios em cascata).")

# Ficheiros de scan em disco associados a este dominio. Cobre tanto o nome
# completo (ebury.com_*) como o primeiro rotulo isolado (ebury_*), porque
# scans manuais lancados a mao por este chat usaram esse nome mais curto.
short_name = DOMAIN.split(".")[0]
removed_files = []
patterns = [
    f"nuclei_{DOMAIN}*.json", f"nikto_{DOMAIN}*.json", f"httpx_{DOMAIN}*.json",
    f"ffuf_{DOMAIN}*.json", f"subs_{DOMAIN}*", f"{DOMAIN}_*.jsonl",
    f"{DOMAIN}_urls.txt", f"{DOMAIN}_manual*", f"{DOMAIN}_import*",
    f"dnsx_{DOMAIN}*.txt", f"dnsx_input_{DOMAIN}*.txt",
    f"waybackurls_{DOMAIN}*.txt", f"gau_{DOMAIN}*.txt",
]
if short_name and short_name != DOMAIN:
    patterns += [f"{short_name}_urls.txt", f"{short_name}_manual*", f"{short_name}_import*"]
for pattern in patterns:
    for path in m.DATA_DIR.glob(pattern):
        path.unlink(missing_ok=True)
        removed_files.append(path.name)

shots_dir = m.SCREENSHOTS_DIR / DOMAIN
if shots_dir.exists():
    shutil.rmtree(shots_dir)
    removed_files.append(f"screenshots/{DOMAIN}/")

print(f"Ficheiros removidos: {len(removed_files)}")
for name in removed_files:
    print(f"  - {name}")

if not m.load_state().get("targets", {}).get(DOMAIN):
    print(f"'{DOMAIN}' apagado. Pronto para Launch Scan do zero.")
else:
    print(f"AVISO: '{DOMAIN}' ainda aparece no state apos o delete.")
