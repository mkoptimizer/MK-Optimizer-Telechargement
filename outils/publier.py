"""Contrôle le paquet déposé, écrit le manifeste de mise à jour et le signe. Rien n'est produit au moindre doute.

  python3 -I outils/publier.py cle  <fichier-cle-publique>            crée la clé publique (ou vérifie qu'elle correspond)
  python3 -I outils/publier.py signe <dossier> <fichier-cle-publique>  signe la version du dossier

La clé privée vient de la variable UPDATE_SIGNING_KEY ; elle n'est jamais affichée ni écrite dans le dépôt.
"""
import base64, datetime, hashlib, json, os, pathlib, re, subprocess, sys, tempfile

CANAL = "beta"


def refus(texte):
    sys.exit("REFUS : " + texte)


def ssl(*args, entree=None):
    r = subprocess.run(["openssl", *args], input=entree, capture_output=True)
    if r.returncode:
        refus("la clé est illisible ou la signature est fausse")
    return r.stdout


def cle_privee(dossier):
    texte = "".join(l for l in os.environ.get("UPDATE_SIGNING_KEY", "").splitlines() if "-----" not in l)
    texte = re.sub(r"\s", "", texte)
    if not texte:
        refus("le secret UPDATE_SIGNING_KEY est absent")
    try:
        der = base64.b64decode(texte, validate=True)
    except ValueError:
        refus("le secret UPDATE_SIGNING_KEY n'a pas été copié en entier")
    f = pathlib.Path(dossier, "k.der")
    f.touch(mode=0o600)
    f.write_bytes(der)
    if b"prime256v1" not in ssl("pkey", "-inform", "DER", "-in", str(f), "-noout", "-text_pub"):
        refus("clé ECDSA P-256 attendue")
    return str(f)


def publique(cle):
    return ssl("pkey", "-inform", "DER", "-in", cle, "-pubout").decode()


def signe(dossier, fichier_publique, cle, tmp):
    d = pathlib.Path(dossier)
    if publique(cle).split() != pathlib.Path(fichier_publique).read_text().split():
        refus("cette clé n'est pas celle du logiciel : les mises à jour seraient refusées")
    complets = [a for a in json.loads((d / f"releases.{CANAL}.json").read_text("utf-8-sig"))["Assets"] if a["Type"] == "Full"]
    if len(complets) != 1:
        refus("un seul paquet complet attendu")
    a = complets[0]
    nom = a["FileName"]
    if not re.fullmatch(r"MKOptimizerApp-[\w.-]+-full\.nupkg", nom) or not re.fullmatch(r"\d+\.\d+\.\d+(-[\w.]+)?", a["Version"]):
        refus("nom ou version inattendus")
    octets = (d / nom).read_bytes()
    sha = hashlib.sha256(octets).hexdigest()
    if sha != a["SHA256"].lower() or len(octets) != a["Size"]:
        refus("le paquet ne correspond pas à son empreinte")
    ici = datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0)
    date = lambda t: t.isoformat()
    # nouveautes.json : {"fr": ["…"], "en": ["…"], "es": ["…"], "ru": ["…"]}, montré dans la fenêtre « Mise à jour »
    nouveau = json.loads((d / "nouveautes.json").read_text("utf-8"))
    if set(nouveau) != {"fr", "en", "es", "ru"} or not all(isinstance(l, list) and 0 < len(l) <= 12 and all(isinstance(t, str) and 0 < len(t) <= 200 for t in l) for l in nouveau.values()):
        refus("nouveautes.json incomplet")
    corps = json.dumps({
        "schema": 1, "appId": "MKOptimizer", "channel": CANAL, "version": a["Version"], "sequence": int(ici.timestamp()),
        "publishedUtc": date(ici), "expiresUtc": date(ici + datetime.timedelta(days=90)),
        "packageFile": nom, "packageSha256": sha, "packageSize": len(octets), "minimumSafeVersion": "0.0.0",
        "revokedVersions": [], "downgradeAuthorized": False, "notes": json.dumps(nouveau, ensure_ascii=False)}, indent=2).encode()
    m = d / f"mk-release.{CANAL}.json"
    m.write_bytes(corps)
    sig = ssl("dgst", "-sha256", "-keyform", "DER", "-sign", cle, str(m))
    s = pathlib.Path(tmp, "s")
    s.write_bytes(sig)
    ssl("dgst", "-sha256", "-verify", fichier_publique, "-signature", str(s), str(m))
    pathlib.Path(str(m) + ".sig").write_text(base64.b64encode(sig).decode())
    print("Version", a["Version"], "signée.")


def main(a):
    with tempfile.TemporaryDirectory() as tmp:
        cle = cle_privee(tmp)
        if a[:1] == ["cle"] and len(a) == 2:
            f = pathlib.Path(a[1])
            if f.exists() and f.read_text().split() != publique(cle).split():
                refus("une autre clé est déjà utilisée par le logiciel : remets l'ancienne dans le secret")
            f.write_text(publique(cle))
            print("Clé correcte.")
        elif a[:1] == ["signe"] and len(a) == 3:
            signe(a[1], a[2], cle, tmp)
        else:
            sys.exit(__doc__)


main(sys.argv[1:])
