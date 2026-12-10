# OSINT Toolkit

Ferramenta de linha de comando do para consultar registros DNS, dados WHOIS e o certificado TLS de um domínio. A ferramenta classifica os endereços IPv4 do DNS e armazena os resultados no MySQL.

## Instalação

Use Python 3.11 ou superior e um servidor MySQL. Execute os comandos na raiz do projeto.

```sh
python -m venv .venv
```

Ative o ambiente virtual com `source .venv/bin/activate` em Bash ou Zsh, ou com `.\.venv\Scripts\Activate.ps1` no PowerShell. Em seguida, instale as dependências.

```sh
python -m pip install -r requiriments.txt
```

## Banco de dados

Execute este SQL com uma conta que tenha permissão para criar o banco e as tabelas. Se usar outro nome de banco, altere o SQL e configure `OSINT_DB_NAME` com o mesmo nome.

```sql
CREATE DATABASE IF NOT EXISTS osint_toolkit CHARACTER SET utf8mb4;
USE osint_toolkit;

CREATE TABLE IF NOT EXISTS scans (
    id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
    domain VARCHAR(253) NOT NULL
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS scan_results (
    id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
    scan_id BIGINT UNSIGNED NOT NULL,
    module VARCHAR(32) NOT NULL,
    field VARCHAR(255) NOT NULL,
    value TEXT,
    FOREIGN KEY (scan_id) REFERENCES scans(id)
) ENGINE=InnoDB;
```

Configure as variáveis de ambiente abaixo na sessão em que executará a ferramenta. A conta usada pelo aplicativo precisa de permissão para inserir em ambas as tabelas e ler `scan_results`.

| Variável | Valor padrão |
| --- | --- |
| `OSINT_DB_HOST` | `localhost` |
| `OSINT_DB_USER` | `root` |
| `OSINT_DB_PASSWORD` | Sem valor padrão. Use a senha da conta MySQL. |
| `OSINT_DB_NAME` | `osint_toolkit` |

## Uso

Execute `python main.py` e informe um domínio como `example.com`. A ferramenta exibe o ID da investigação após gravar os resultados. Falhas individuais nas consultas ficam registradas no módulo correspondente.

Para imprimir um relatório, use o ID exibido no fim da execução. Aqui, o ID de exemplo é `1`.

```sh
python -c "from reporter import generate_report; generate_report(1)"
```

## Testes

Execute `python -m unittest -v`. Os testes automatizados usam respostas simuladas e podem rodar sem acesso à rede ou a um servidor MySQL.
