"""Vetores de teste públicos de RFC não são segredo: a trava não pergunta nem barra (caso de 23/11/2026).

Rodar: python3 -m unittest discover -s gitleaks

Em 23/11/2026 o commit de um teste de um repo interno parou numa confirmação da trava de segredos por causa do
exemplo da RFC 6455 (Sec-WebSocket-Key do handshake de exemplo, seção 1.3), que a regra generic-api-key pegou. Os
valores daqui são montados na hora (J(...)): se o texto deste arquivo formasse a linha do caso, a trava de quem não
tem esta regra ainda barraria o próprio repo.

Cada caso daqui foi conferido contra a config sem a allowlist (ou sem a âncora, ou sem o targetRules): os NEGATIVOS
são pegos sem ela, o POSITIVO da chave dentro de um valor maior deixa de ser pego sem a âncora ^…$, e os casos de
OUTRAS_REGRAS deixam de ser pegos sem o targetRules.

Sem gitleaks no PATH (ou na variável GITLEAKS), os testes são pulados. O CI (validate-gitleaks.yml) instala o
gitleaks fixado antes de rodar.
"""
import json
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

REGRAS = Path(__file__).resolve().parent / "seazone.toml"
J = "".join
RFC6455_CHAVE = J(["dGhlIHNhbXBsZSBu", "b25jZQ=="])  # RFC 6455, 1.3: "the sample nonce" em base64
RFC6455_ACEITE = J(["s3pPLMBiTxaQ9kYG", "zzhZRbK+xOo="])  # RFC 6455, 1.3: o Sec-WebSocket-Accept do exemplo
INVENTADA = J(["Qm9yZGFkb1ZhbG9y", "WHlaMjAyNnE="])  # mesmo formato, valor inventado: tem que continuar pego

POSITIVOS = [
    ("chave-inventada", f'const headers = {{ "Sec-WebSocket-Key": "{INVENTADA}" }};\n'),
    # a chave da RFC dentro de um valor inventado maior não é o exemplo: trava a âncora ^…$ da allowlist
    ("chave-rfc-dentro-de-valor-maior", f'const headers = {{ "Sec-WebSocket-Key": "Qm9y{RFC6455_CHAVE}ZGFk" }};\n'),
]
NEGATIVOS = [
    ("rfc6455-chave", f'const headers = {{ "Sec-WebSocket-Key": "{RFC6455_CHAVE}" }};\n'),
    ("rfc6455-aceite", f'const acceptKey = "{RFC6455_ACEITE}";\n'),
]
# A allowlist vale só para a generic-api-key: a chave da RFC usada como senha, senha de URL ou "chave" em português
# segue pega pela regra de cada uma. Arquivo .py comum (fora de pasta ou nome de teste, que essas regras liberam).
OUTRAS_REGRAS = [
    ("senha-no-codigo", f'senha = "{RFC6455_CHAVE}"\n'),
    ("uri-with-password", f'DATABASE_URL = "postgres://u:{RFC6455_CHAVE}@h/db"\n'),
    ("generico-em-portugues", f'chave = "{RFC6455_CHAVE}"\n'),
]


def _gitleaks():
    return os.environ.get("GITLEAKS") or shutil.which("gitleaks")


def _achados(casos, sufixo=".test.js"):
    with tempfile.TemporaryDirectory() as pasta:
        pasta = Path(pasta)
        for cid, conteudo in casos:
            (pasta / f"{cid}{sufixo}").write_text(conteudo, encoding="utf-8")
        relatorio = pasta / "relatorio.json"
        subprocess.run([_gitleaks(), "dir", str(pasta), "--config", str(REGRAS),
                        "--no-banner", "--log-level", "error", "--exit-code", "0",
                        "--report-format", "json", "--report-path", str(relatorio)], check=True)
        achados = {}
        for a in json.loads(relatorio.read_text(encoding="utf-8")):
            achados.setdefault(Path(a["File"]).name.split(".")[0], set()).add(a["RuleID"])
        return achados


@unittest.skipUnless(_gitleaks(), "gitleaks não instalado")
class VetoresPublicos(unittest.TestCase):
    def test_exemplo_da_rfc6455_nao_e_segredo(self):
        self.assertEqual(sorted(_achados(NEGATIVOS)), [])

    def test_chave_inventada_no_mesmo_formato_segue_pega(self):
        achados = _achados(POSITIVOS)
        self.assertEqual(sorted(c for c, _ in POSITIVOS if c not in achados), [])

    def test_allowlist_so_vale_para_generic_api_key(self):
        achados = _achados(OUTRAS_REGRAS, sufixo=".py")
        self.assertEqual(sorted(regra for regra, _ in OUTRAS_REGRAS if regra not in achados.get(regra, set())), [])


if __name__ == "__main__":
    unittest.main()
