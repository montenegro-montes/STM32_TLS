"""Export mode-14 IRQ probe reports from a saved campaign to CSV."""
import argparse
import csv
import json
from pathlib import Path


FIELDS = (
    'attempt_id', 'core_clock_hz', 'irq_body_cycles', 'irq_calls',
    'irq_body_us_per_call', 'probe_base_cycles', 'probe_inner_cycles',
    'probe_total_cycles', 'probe_entry_approx_cycles', 'nvic_overhead_cycles',
    'full_irq_us_per_call_estimate', 'tau_isr_cycles', 'tau_isr_calls',
    'rx_bytes_total_transport', 'tau_isr_window', 'nvic_overhead_scope',
)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('campaign', type=Path, help='directory containing campaign.json')
    parser.add_argument('--csv', type=Path, required=True)
    args = parser.parse_args()
    campaign = json.loads((args.campaign / 'campaign.json').read_text())
    clocks = {r['attempt_id']: r['core_clock_hz'] for r in campaign['results']}
    rows = []
    for path in sorted(args.campaign.glob('*-host.json')):
        report = json.loads(path.read_text())
        diag = report.get('uart_diagnostics', {})
        if diag.get('version') != 4:
            continue
        attempt_id = path.name.removesuffix('-host.json')
        hz = clocks[attempt_id]
        calls = diag['irq_calls']
        rows.append({
            'attempt_id': attempt_id, 'core_clock_hz': hz,
            'irq_body_cycles': diag['irq_body_cycles'], 'irq_calls': calls,
            'irq_body_us_per_call': 1e6 * diag['irq_body_cycles'] / calls / hz if calls else '',
            'probe_base_cycles': diag['probe_base_cycles'],
            'probe_inner_cycles': diag['probe_inner_cycles'],
            'probe_total_cycles': diag['probe_total_cycles'],
            'probe_entry_approx_cycles': diag['probe_entry_approx_cycles'],
            'nvic_overhead_cycles': diag['nvic_overhead_cycles'],
            'full_irq_us_per_call_estimate':
                1e6 * (diag['irq_body_cycles'] / calls + diag['nvic_overhead_cycles']) / hz
                if calls else '',
            'tau_isr_cycles': diag['tau_isr_cycles'],
            'tau_isr_calls': diag['tau_isr_calls'],
            'rx_bytes_total_transport': diag['rx_bytes'],
            'tau_isr_window': diag['tau_isr_window'],
            'nvic_overhead_scope': diag['nvic_overhead_scope'],
        })
    if not rows:
        parser.error('No version-4 IRQ probe reports in this campaign')
    args.csv.parent.mkdir(parents=True, exist_ok=True)
    with args.csv.open('w', newline='') as output:
        writer = csv.DictWriter(output, fieldnames=FIELDS)
        writer.writeheader()
        writer.writerows(rows)
    print(f'{len(rows)} IRQ probe reports: {args.csv}')


if __name__ == '__main__':
    main()
