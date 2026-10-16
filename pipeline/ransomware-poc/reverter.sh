#!/usr/bin/env bash
# Reverte a simulacao do ransomware-poc.sh (XOR e sua propria inversa).
set -e
TARGET_DIR="$(cd "${1:-/root/dados_empresa}" && pwd)"
CHAVE="LAB"

python3 - "$TARGET_DIR" "$CHAVE" <<'PYEOF'
import sys, os, glob

target_dir, chave = sys.argv[1], sys.argv[2]
chave_b = chave.encode()

def xor(data: bytes) -> bytes:
    return bytes(b ^ chave_b[i % len(chave_b)] for i, b in enumerate(data))

for caminho in sorted(glob.glob(os.path.join(target_dir, "*.txt.locked"))):
    with open(caminho, "rb") as f:
        conteudo = f.read()
    original = xor(conteudo)
    novo_caminho = caminho[:-len(".locked")]
    with open(novo_caminho, "wb") as f:
        f.write(original)
    os.remove(caminho)
    print(f"   restaurado: {os.path.basename(novo_caminho)}")

nota = os.path.join(target_dir, "LEIA-ME_PARA_RECUPERAR.txt")
if os.path.exists(nota):
    os.remove(nota)
    print("   nota de resgate removida")
PYEOF
echo ">> Arquivos restaurados."
