#!/usr/bin/env bash
set -euo pipefail

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
project_dir="$(cd "${script_dir}/.." && pwd)"
backend_dir="${project_dir}/backend"
report_path="${1:-${backend_dir}/target/default-engine-quality-report.json}"
generated_report="${backend_dir}/target/default-engine-quality-report.json"

cd "${backend_dir}"
./mvnw -DforkCount=0 -Dtest=DefaultEngineQualityBaselineReportTest test

test -f "${generated_report}"
if [[ "${report_path}" != "${generated_report}" ]]; then
  mkdir -p "$(dirname "${report_path}")"
  cp "${generated_report}" "${report_path}"
fi
printf '%s\n' "$(cd "$(dirname "${report_path}")" && pwd)/$(basename "${report_path}")"
