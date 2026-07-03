# Log Analyzer / Mini-SIEM

Le arquivos de auth.log e aponta tentativas de brute force por SSH. Em vez de so
contar falhas, usa uma janela de tempo deslizante pra separar ataque de gente
que esqueceu a senha.

## A ideia central: janela deslizante

Contar "5 falhas no total" nao diz nada: podem ser 5 erros espalhados numa
semana. O que caracteriza brute force e a rajada.

Este analisador procura o pico de falhas dentro de uma janela de N segundos
(padrao 60). "5 falhas em 60 segundos" gera alerta; "5 falhas ao longo do dia"
nao. E a diferenca entre deteccao de verdade e contagem burra.

A varredura usa dois ponteiros sobre os timestamps ordenados de cada IP, entao
roda em tempo linear mesmo em logs grandes.

## O que ele reporta

- IPs com rajada de falhas, ordenados pelo pico na janela
- Total de falhas, primeira e ultima tentativa de cada IP
- Horario de pico das falhas no dia
- IPs que erraram muito e DEPOIS tiveram login aceito (possivel invasao)
- Exportacao dos alertas em CSV

## Como rodar

```bash
pip install -r requirements.txt

# gera um log de exemplo (trafego normal + uma rajada de ataque)
python generate_sample.py

# analisa
python cli.py sample_auth.log

# ajustando a regra e exportando
python cli.py sample_auth.log --window 30 --threshold 10 -o alerts.csv
```

## Testes

```bash
python -m pytest test_detector.py -q
```

Cobrem: rajada detectada, falhas espalhadas ignoradas, abaixo do limite
ignorado, e login aceito apos ataque.

## Stack

- Python 3.13
- pandas (agregacao e relatorio)
- regex + datetime (parsing do log)
