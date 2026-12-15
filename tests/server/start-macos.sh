#!/bin/sh
# Start postgres and LDK vss-server e4c83590 on macOS, which has no docker on CI.
# Each VSS_* variable keeps the caller's value, else it takes the default below.
set -eu
export VSS_PSQL_ADDRESS="${VSS_PSQL_ADDRESS:-127.0.0.1:5432}"
export VSS_PSQL_USERNAME="${VSS_PSQL_USERNAME:-postgres}"
export VSS_PSQL_PASSWORD="${VSS_PSQL_PASSWORD:-postgres}"
export VSS_PSQL_DEFAULT_DB="${VSS_PSQL_DEFAULT_DB:-postgres}"
export VSS_PSQL_VSS_DB="${VSS_PSQL_VSS_DB:-vss}"
export VSS_BIND_ADDRESS="${VSS_BIND_ADDRESS:-127.0.0.1:8080}"
brew install postgresql@16 protobuf
brew services start postgresql@16
PG=$(brew --prefix postgresql@16)/bin
until "$PG/pg_isready" -q; do sleep 1; done
"$PG/createuser" -s postgres || true
"$PG/psql" -U postgres -d postgres -c "ALTER USER postgres PASSWORD 'postgres'"
git clone https://github.com/lightningdevkit/vss-server.git vss
git -C vss checkout e4c835902cdec97676ee8d11b4fa418b23711d9e
(cd vss/rust && cargo build --release --no-default-features --features sigs)
nohup vss/rust/target/release/vss-server vss/rust/server/vss-server-config.toml > vss.log 2>&1 &
"$(dirname "$0")/wait.sh"
