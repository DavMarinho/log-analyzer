import argparse
import sys

import pandas as pd

from detector import detect_bruteforce, successful_after_attack
from parser import parse_file


def build_parser():
    p = argparse.ArgumentParser(
        description="Analisa auth.log e aponta tentativas de brute force."
    )
    p.add_argument("logfile", help="caminho do auth.log")
    p.add_argument("-w", "--window", type=int, default=60,
                   help="tamanho da janela em segundos (padrao 60)")
    p.add_argument("-t", "--threshold", type=int, default=5,
                   help="falhas na janela para gerar alerta (padrao 5)")
    p.add_argument("-o", "--output", help="salva os alertas num CSV")
    return p


def main():
    args = build_parser().parse_args()

    events = parse_file(args.logfile)
    if not events:
        print("Nenhum evento de login reconhecido no arquivo.")
        return 1

    total_fail = sum(1 for e in events if e["status"] == "Failed")
    total_ok = sum(1 for e in events if e["status"] == "Accepted")
    print(f"Eventos: {len(events)} | Falhas: {total_fail} | Sucessos: {total_ok}\n")

    alerts = detect_bruteforce(events, args.window, args.threshold)

    if not alerts:
        print(f"Nenhum brute force detectado "
              f"(regra: {args.threshold}+ falhas em {args.window}s).")
        return 0

    df = pd.DataFrame(alerts)
    view = df[["ip", "peak_in_window", "total_failures",
               "first_seen", "last_seen"]].copy()
    view.columns = ["IP", "Pico/janela", "Total falhas", "Primeira", "Ultima"]

    print(f"ALERTAS DE BRUTE FORCE ({args.threshold}+ falhas em {args.window}s)")
    print("-" * 60)
    print(view.to_string(index=False))

    # horario de pico das tentativas
    hours = pd.Series(
        e["timestamp"].hour for e in events if e["status"] == "Failed"
    )
    print(f"\nHorario de pico de falhas: {hours.mode().iloc[0]:02d}h")

    compromised = successful_after_attack(events, [a["ip"] for a in alerts])
    if compromised:
        print("\nATENCAO - login aceito APOS rajada de falhas (possivel invasao):")
        for c in compromised:
            print(f"  {c['ip']} -> usuario '{c['user']}' em {c['when']}")

    if args.output:
        df.to_csv(args.output, index=False)
        print(f"\nAlertas salvos em: {args.output}")

    return 0


if __name__ == "__main__":
    sys.exit(main())
