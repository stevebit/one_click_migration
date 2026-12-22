# OntarioMD CDS 5.1 / 5.2 XSD Schema Sources

- Reference Specification Library: https://www.ontariomd.ca/emr-certification/library/specifications
- Standards: OntarioMD EMR Core Data Set Standard (CDS-S) v5.1 / v5.2 and EMR Data Migration v5.1 / v5.2
- Usage: Soft-validation only in `app/core/cds_parser.py` (XSD errors become non-fatal warnings; never reject a patient chart on XSD mismatch).
- Note: Replace these offline structural XSDs with the official OntarioMD distribution ZIP XSDs and update SHA-256 checksums before Gate G1 pilot validation.
