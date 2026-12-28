# Asset installation recovery

This procedure is for the operator running `rigsignal assets install`.

## What exit 4 means

Exit 4 means that remote state may be partial.  The current invocation may have
issued a mutating request, or a protected active transaction record from an
earlier invocation records `possible_mutation=true`.  Therefore a later run can
return exit 4 even when it issues no request.  It remains exit 4 until complete
re-observation and reconciliation clear the durable uncertainty.

For a pipeline or Elasticsearch role, a detected concurrent overwrite is also
an exit-4 halt.  The installer retains the transaction record and diagnostic
evidence, makes no further writes after detection, and does not delete, PUT, or
auto-restore the object.

## Operator recovery path

1. Preserve the installer output, `RIGSIGNAL_FAILURE_SITE`, and the protected
   transaction record.  Do not delete the record to force a different exit.
2. Inspect the named remote object and coordinate with its owner.  In particular,
   treat a pipeline/role detector result as possible concurrent ownership, not
   permission for the installer to overwrite it.
3. If the object must be restored, perform that restoration manually under the
   operator's change-control process after preserving the diagnostic evidence.
   The installer has no automatic restoration path.
4. Re-run the same command after the remote state is exact or has been manually
   reconciled.  A successful complete verification clears the uncertainty; an
   unresolved record continues to return exit 4.

`--repair` can reconcile only a proven RigSignal-owned Elasticsearch object.
It cannot rewrite a present divergent Kibana saved object, space, or role.
The installer often doesn't tell you which Kibana object differs.  If you don't
know which one it is, delete nothing.

- **Never delete a Kibana space to get past this.**  Kibana deletes everything
  in the space with it, your own dashboards too, and that can't be undone.
- **Don't delete a role, a data view, or a tag either.**  Other users or your
  own dashboards may need it.
- **Delete a dashboard that differs only if you can do without it**, and keep a
  copy under another name first.  Then rerun the installer.  It doesn't always
  create the dashboard again, even if it reports success.  After an `--upgrade`
  or `--allow-downgrade` that ended with exit 4, delete nothing.
- **In every other case** leave everything as it is and ask in an
  [issue](https://github.com/MathewRJ/RigSignal/issues).  Issues are public:
  leave out addresses, user names, and credentials.
