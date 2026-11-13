"""
CLI (Command Line Interface) for the Framework.
"""
import click
import json
from pathlib import Path
from datetime import datetime

from src.pipeline.orchestrator import Orchestrator
from src.m4_verifier.verifier import verifier_pipeline
from src.common.logger import configure_logging

@click.command()
@click.option('--shellcode', '-s', required=True, help='Path to input raw shellcode (.bin)')
@click.option('--arch', '-a', default='auto', help='Target architecture: x64, x86, or auto')
@click.option('--threshold', '-t', default=90, help='Minimum Evasion Score to accept (default: 90)')
@click.option('--max-iter', '-m', default=3, help='Maximum Feedback Loop iterations (default: 3)')
def main(shellcode, arch, threshold, max_iter):
    """Shellcode Evasion Framework - Automated Loader Generator and Evasion Scorer"""
    
    configure_logging(console_level=30) # Only show WARNING and ERROR
    
    click.secho(f"[*] Target input: {shellcode}", fg="cyan")
    click.secho(f"[*] Arch: {arch} | Threshold: {threshold} | Max Iterations: {max_iter}\n", fg="cyan")

    m1_cfg = {"architecture": arch}
    m2_cfg = {
        "key_strategy": "static",
        "chunking": {"strategy": "random", "min_size": 64, "max_size": 256},
        "null_byte": {"enabled": True},
        "entropy": {"enabled": True}
    }

    orch = Orchestrator(m1_config=m1_cfg, m2_config=m2_cfg)
    
    def rebuild_callback(iteration: int) -> str:
        click.secho(f"[*] [FEEDBACK LOOP] Low score, triggering rebuild (Iteration {iteration})...", fg="yellow")
        result = orch.run(shellcode)
        return str(result.loader_path)

    # Run Pipeline
    final_result = verifier_pipeline(
        rebuild_callback=rebuild_callback,
        threshold=threshold,
        max_iterations=max_iter
    )
    
    # Save Report
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    report_dir = Path("output/reports")
    report_dir.mkdir(parents=True, exist_ok=True)
    report_path = report_dir / f"report_{timestamp}.json"
    
    with open(report_path, 'w', encoding='utf-8') as f:
        json.dump(final_result, f, indent=4)
    
    # Print final result
    click.secho("\n" + "="*50, fg="green")
    click.secho(" COMPLETED!", fg="green", bold=True)
    click.secho(f" Status: {final_result['status']}", fg="green")
    click.secho(f" Evasion Score: {final_result['final_score']}/100", fg="green")
    click.secho(f" Best Loader: {final_result['best_loader']}", fg="green")
    click.secho(f" Detailed Report: {report_path}", fg="green")
    click.secho("="*50, fg="green")
    click.secho("\n=> Copy the loader above to the Windows VM for dynamic testing!", fg="cyan")

if __name__ == '__main__':
    main()