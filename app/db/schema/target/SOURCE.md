# Target schema source

- Captured: 22 Dec 2026
- Server: `northstar-stg-psql-6e47`
- Database: `northstar`
- Method: `pg_dump --schema-only`
- Rows read: none
- Production databases: not inspected

`northstar_staging_chart_subset.sql` is the chart-table subset used by local tests.

`required_enclave_overlay.sql` adds columns that the importer needs and that staging does not have. Use the overlay only in local tests.
