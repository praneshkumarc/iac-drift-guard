# Regenerate: vhs docs/demo/demo.tape   (from the repo root; needs opa, no cloud account or model)
Output docs/demo/demo.gif
Require opa
Set Shell bash
Set FontSize 15
Set Width 1200
Set Height 500
Set Padding 18
Set TypingSpeed 25ms
Hide
Type "export PS1='$ ' && clear"
Enter
Show
Type "# A refresh-only plan: SSH opened to the world, a database made public, a bucket deleted"
Enter
Type "python3 scripts/drift_check.py --plan-json examples/refresh_only_plan.json --out /tmp/drift-demo > /dev/null"
Enter
Sleep 4s
Type "grep -E '^###|Why|violations|outside' /tmp/drift-demo/drift_report.md"
Enter
Sleep 6s
