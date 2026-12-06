"""Banco da regra generico-em-portugues para valor de texto com dois-pontos, com o gitleaks de verdade.

Rodar: python3 -m unittest discover -s gitleaks

Caso de 27/11/2026 (seazone-skills#1369): num teste do Claude Cockpit, a chave de um alarme
(`chave: 'tarefa-windows:Alfa'`) parou um push numa pergunta da trava. O valor é texto (letras, hífen e
dois-pontos), sem dígito: é nome de campo, não chave. O allowlist «valor sem dígito» já aceitava letras,
`_`, `/`, `.` e `-`; agora aceita também `:`. Valor com dígito segue pego.

Os valores daqui são inventados e montados na hora (J(...)): se o texto deste arquivo formasse uma chave, a
própria trava barraria este repo.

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
REGRA = "generico-em-portugues"
J = "".join

# (id, conteúdo): a regra NÃO pode pegar (texto sem dígito, com dois-pontos)
NEGATIVOS = [
    ("alarme-do-caso", J(["  g.alarme({ tipo: 'tarefa-windows', chave: 'tarefa-windows", ":Alfa', texto: 'falhou' })\n"])),
    ("dois-pontos-e-maiusculas", J(["chave: 'RotinaDeSaude:Verif", "icacaoNoturna'\n"])),
]

# (id, conteúdo): a regra TEM que pegar (controle: mesmo formato, com dígito)
POSITIVOS = [
    ("com-digito", J(["chave: 'tarefa-wind", "ows:K7qM2r9PzT4w'\n"])),
]


def _gitleaks():
    return os.environ.get("GITLEAKS") or shutil.which("gitleaks")


def _achados(casos):
    """Roda só a regra sobre todos os casos (um arquivo por caso) e devolve os ids pegos."""
    with tempfile.TemporaryDirectory() as pasta:
        pasta = Path(pasta)
        for cid, conteudo in casos:
            (pasta / f"{cid}.mjs").write_text(conteudo, encoding="utf-8")
        relatorio = pasta / "relatorio.json"
        subprocess.run([_gitleaks(), "dir", str(pasta), "--config", str(REGRAS),
                        "--enable-rule", REGRA,
                        "--no-banner", "--log-level", "error", "--exit-code", "0",
                        "--report-format", "json", "--report-path", str(relatorio)], check=True)
        return {Path(a["File"]).stem for a in json.loads(relatorio.read_text(encoding="utf-8"))}


@unittest.skipUnless(_gitleaks(), "gitleaks não instalado")
class GenericoEmPortuguesTexto(unittest.TestCase):
    def test_texto_com_dois_pontos_nao_e_chave(self):
        self.assertEqual(sorted(_achados(NEGATIVOS)), [])

    def test_valor_com_digito_segue_pego(self):
        self.assertEqual(sorted(c for c, _ in POSITIVOS if c not in _achados(POSITIVOS)), [])


if __name__ == "__main__":
    unittest.main()
