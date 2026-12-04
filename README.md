# LogRotateFence

**Linux Log Rotation Security & Integrity Governance Engine**

[![CI](https://github.com/felipewatter/logrotatefence/actions/workflows/ci.yml/badge.svg)](https://github.com/felipewatter/logrotatefence/actions/workflows/ci.yml) [![Release](https://img.shields.io/github/v/release/felipewatter/logrotatefence)](https://github.com/felipewatter/logrotatefence/releases) [![Python](https://img.shields.io/badge/Python-3.11--3.14-blue)](https://www.python.org/) [![MIT](https://img.shields.io/badge/License-MIT-green)](LICENSE)

Português | [English](README.en.md)

## Visão geral

Motor offline de governança de segurança de rotação de logs Linux, destinado a equipes de infraestrutura, SOC, Blue Team, SRE e DevSecOps. Examina **snapshots JSON normalizados de configuração efetiva e metadados POSIX declarados**, não os logs em si. Correlaciona caminhos, identidades, permissões, hashes aprovados, retenção nominal e mudanças em relação a uma baseline protegida.

O manual oficial do logrotate esclarece que `su` altera a identidade de rotação, mas não a identidade dos hooks, que executam como o invocador. A rotação privilegiada em diretórios controlados por usuários menos confiáveis também requer cuidado. O projeto transforma essas preocupações em regras conservadoras de governança local.

![Arquitetura do motor](docs/assets/architecture.svg)

## Capacidades

- 24 regras de auditoria e 5 tipos de regra de mudança, com severidade e fingerprints SHA-256 estáveis.
- Avaliação de todos os ancestrais dos caminhos declarados, inclusive `/`, com detecção de evidência ausente, links simbólicos, hard links, proprietários e escrita não confiável em operações de root.
- Separação entre identidade de invocação e identidade efetiva declarada por `su`; scripts são analisados sob a identidade do invocador.
- Allowlist de hashes de scripts inline, arquivos de configuração e dependências declaradas dos hooks. Nunca executa scripts.
- Restrições de permissões e propriedade do novo log, limites de rotação, aviso sobre `copytruncate` e gatilhos por tamanho.
- Comparação de baseline e candidato: jobs novos/removidos, campos modificados, metadados e identidade de invocação.
- JSON estrito, limites de entrada, rejeição de chaves duplicadas e caminhos não canônicos; relatórios texto, JSON e SARIF 2.1.0 sem caminhos brutos.
- Runtime apenas com biblioteca padrão Python, sem rede e sem necessidade de root.

![Fronteira de privilégios](docs/assets/trust-chain.svg)

## Início rápido

Python 3.11–3.14. Na raiz do repositório:

```sh
git clone https://github.com/felipewatter/logrotatefence.git
cd logrotatefence
python -m logrotatefence audit --snapshot examples/baseline.json --policy examples/policy.json
python -m logrotatefence audit --snapshot examples/candidate.json --policy examples/policy.json --format json
python -m logrotatefence diff --snapshot examples/candidate.json --baseline examples/baseline.json --policy examples/policy.json --format sarif
```

O exemplo seguro retorna 0. O candidato sintético retorna 1. Entradas inválidas retornam 2. O limiar padrão é `high`; use `--fail-on medium` para bloquear também riscos médios. Um resultado PASS não significa ausência de achados nem segurança comprovada. Os fingerprints identificam a combinação regra/job/campo, não autenticam evidências.

| Código | Significado |
|---|---|
| 0 | Nenhum achado no limiar ou acima |
| 1 | Gate bloqueado |
| 2 | Entrada ou argumentos inválidos |

O caso sintético de comparação registra 4 achados críticos, 13 altos e 2 médios. Todos os exemplos são fictícios, incluindo hashes demonstrativos; nunca os utilize como política real.

## Integração DevSecOps

```sh
python -m logrotatefence diff --snapshot candidate.json --baseline trusted/baseline.json --policy trusted/policy.json --format json
```

Obtenha a política, a baseline e o motor de uma fonte revisada e independente do autor da alteração. Não execute código arbitrário de PR com tokens de escrita. Não interprete um arquivo autodeclarado como evidência autenticada; use coleta e assinatura externas quando necessárias. O SARIF não contém localizações de código; a ingestão no GitHub Code Scanning não foi validada. O relatório contém identificadores de jobs e hashes, que ainda podem ser sensíveis.

## Testes e build

```sh
python -m compileall -q logrotatefence scripts tests
python -m unittest discover -s tests -v
python scripts/build.py
python scripts/smoke.py
```

O build gera `dist/logrotatefence-1.0.0.pyz`, `dist/logrotatefence-1.0.0-source.zip` e `dist/SHA256SUMS.txt`. Verifique os hashes antes de executar. O zipapp não inclui o interpretador Python. O CI está configurado para 12 combinações de Ubuntu, Windows e macOS, Python 3.11–3.14. A publicação por tag executa novamente a matriz antes de criar a release.

## Limites e modelo de confiança

Não interpreta arquivos nativos logrotate.conf, não resolve includes/globs, ACLs, SELinux, capabilities, montagens, grupos suplementares, condições de corrida ou comportamento dinâmico de shell. Exige inventário normalizado por um processo externo confiável, incluindo dependências completas dos hooks e metadados de cada ancestral. Não coleta automaticamente metadados, não verifica os bytes no servidor, não executa logrotate nem scripts, não lê logs e não altera permissões. A análise usa UID/GID e modos declarados; regras locais são conservadoras e podem gerar falsos positivos. A duração `rotate × period_hours` é apenas uma estimativa nominal, não prova de retenção efetiva: frequência, tamanho, maxage, disco e operação real influenciam a preservação. Não certifica conformidade CIS ou legal.

## Documentação

[Arquitetura](docs/ARCHITECTURE.md) · [Contrato de entrada](docs/INPUT.md) · [Catálogo de regras](docs/RULES.md) · [Modelo de ameaças](docs/THREAT_MODEL.md) · [Release](docs/RELEASING.md) · [Política de segurança](SECURITY.md) · [Contribuição](CONTRIBUTING.md) · [Changelog](CHANGELOG.md).

## Referências

- [logrotate(8)](https://man7.org/linux/man-pages/man8/logrotate.8.html)
- [Projeto oficial logrotate](https://github.com/logrotate/logrotate)
- [SUSE Security Team Spotlight](https://security.opensuse.org/2025/10/01/summer-spotlight.html)
- [Lynis: verificações de logging](https://github.com/CISOfy/lynis/blob/master/include/tests_logging)
- [NixOS: módulo logrotate](https://github.com/NixOS/nixpkgs/blob/master/nixos/modules/services/logging/logrotate.nix)

Autor: Felipe Silva ([@felipewatter](https://github.com/felipewatter)). Licença [MIT](LICENSE).
