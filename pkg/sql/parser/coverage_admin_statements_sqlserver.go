// Copyright 2026 GoSQLX Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package parser

import "github.com/ajitpratap0/GoSQLX/pkg/models"

// sqlServerAdministrativeKind recognizes whole object phrases shared by the
// ALTER, CREATE and DROP dispatchers.
func (p *Parser) sqlServerAdministrativeKind(verb, word string, i int) string {
	switch word {
	case "AUTHORIZATION":
		if verb == "ALTER" {
			return "ALTER AUTHORIZATION"
		}
	case "QUEUE":
		if verb == "ALTER" {
			return "ALTER QUEUE"
		}
	case "PARTITION":
		if verb == "ALTER" {
			switch p.wordAt(i + 1) {
			case "SCHEME":
				return "ALTER PARTITION SCHEME"
			case "FUNCTION":
				return "ALTER PARTITION FUNCTION"
			}
		}
	case "FULLTEXT":
		switch {
		case verb == "ALTER" && p.wordAt(i+1) == "INDEX":
			return "ALTER FULLTEXT INDEX"
		case verb == "CREATE" && p.wordAt(i+1) == "CATALOG":
			return "CREATE FULLTEXT CATALOG"
		case verb == "DROP" && p.wordAt(i+1) == "INDEX":
			return "DROP FULLTEXT INDEX"
		}
	case "SERVER":
		if verb == "ALTER" && p.wordAt(i+1) == "CONFIGURATION" && (p.IsSQLServer() || p.wordAt(i+2) == "SET") {
			return "ALTER SERVER CONFIGURATION"
		}
	case "AVAILABILITY":
		if verb == "ALTER" && p.wordAt(i+1) == "GROUP" {
			return "ALTER AVAILABILITY GROUP"
		}
	case "RESOURCE":
		if verb == "ALTER" && p.wordAt(i+1) == "GOVERNOR" {
			return "ALTER RESOURCE GOVERNOR"
		}
	case "WORKLOAD":
		if p.wordAt(i+1) == "GROUP" {
			switch verb {
			case "ALTER":
				return "ALTER WORKLOAD GROUP"
			case "CREATE":
				return "CREATE WORKLOAD GROUP"
			}
		}
	case "EVENT":
		if p.wordAt(i+1) == "SESSION" && (p.IsSQLServer() || p.wordAt(i+3) == "ON") {
			switch verb {
			case "ALTER":
				return "ALTER EVENT SESSION"
			case "DROP":
				return "DROP EVENT SESSION"
			}
		}
	case "ENDPOINT":
		if verb == "ALTER" {
			return "ALTER ENDPOINT"
		}
	case "SECURITY":
		if verb == "ALTER" && p.wordAt(i+1) == "POLICY" {
			return "ALTER SECURITY POLICY"
		}
	case "CREDENTIAL":
		if verb == "ALTER" {
			return "ALTER CREDENTIAL"
		}
	case "ASYMMETRIC":
		if verb == "CREATE" && p.wordAt(i+1) == "KEY" {
			return "CREATE ASYMMETRIC KEY"
		}
	case "CERTIFICATE":
		if verb == "ALTER" {
			return "ALTER CERTIFICATE"
		}
	case "COLUMN":
		if verb == "CREATE" && p.wordAt(i+1) == "MASTER" && p.wordAt(i+2) == "KEY" {
			return "CREATE COLUMN MASTER KEY"
		}
	case "ASSEMBLY":
		if verb == "ALTER" {
			return "ALTER ASSEMBLY"
		}
	case "SERVICE":
		if verb == "ALTER" {
			return "ALTER SERVICE"
		}
	case "ROUTE":
		if verb == "CREATE" {
			return "CREATE ROUTE"
		}
	case "MESSAGE":
		if verb == "ALTER" && p.wordAt(i+1) == "TYPE" {
			return "ALTER MESSAGE TYPE"
		}
	case "XML":
		if verb == "ALTER" && p.wordAt(i+1) == "SCHEMA" && p.wordAt(i+2) == "COLLECTION" {
			return "ALTER XML SCHEMA COLLECTION"
		}
	case "EXTERNAL":
		if verb == "ALTER" && p.wordAt(i+1) == "DATA" && p.wordAt(i+2) == "SOURCE" {
			return "ALTER EXTERNAL DATA SOURCE"
		}
	case "BROKER":
		if verb == "CREATE" && p.wordAt(i+1) == "PRIORITY" {
			return "CREATE BROKER PRIORITY"
		}
	case "DEFAULT":
		if verb == "DROP" {
			return "DROP DEFAULT"
		}
	}
	return ""
}

const sqlServerEventSessionAction = `{ADD EVENT <name> [( [SET {<id> = <val>},...] [ACTION ( <name>,... )] [WHERE <expr>] )]
	| DROP EVENT <name> | ADD TARGET <name> [( SET {<id> = <val>},... )] | DROP TARGET <name>}`

const sqlServerEventSessionOptions = `WITH ( {MAX_MEMORY = <num> [KB | MB] | EVENT_RETENTION_MODE = {ALLOW_SINGLE_EVENT_LOSS | ALLOW_MULTIPLE_EVENT_LOSS | NO_EVENT_LOSS}
	| MAX_DISPATCH_LATENCY = {INFINITE | <num> SECONDS} | MAX_EVENT_SIZE = <num> [KB | MB] | MEMORY_PARTITION_MODE = {NONE | PER_NODE | PER_CPU}
	| TRACK_CAUSALITY = {ON | OFF} | STARTUP_STATE = {ON | OFF}},... )`

const sqlServerEndpointTCP = `AS TCP ( {LISTENER_PORT = <num> | LISTENER_IP = ALL},... )`

const sqlServerEndpointSecurity = `{AUTHENTICATION = {WINDOWS [NTLM | KERBEROS | NEGOTIATE] [CERTIFICATE <id>] | CERTIFICATE <id> [WINDOWS [NTLM | KERBEROS | NEGOTIATE]]}
	| ENCRYPTION = {DISABLED | SUPPORTED | REQUIRED} [ALGORITHM {AES RC4 | RC4 AES | AES | RC4}]}`

const sqlServerEndpointFor = `FOR {TSQL ( ) | SERVICE_BROKER ( {MESSAGE_FORWARDING = {ENABLED | DISABLED} | MESSAGE_FORWARD_SIZE = <num> | ` + sqlServerEndpointSecurity + `},... )
	| DATABASE_MIRRORING ( {ROLE = {WITNESS | PARTNER | ALL} | ` + sqlServerEndpointSecurity + `},... )}`

var sqlServerAdministrativeForms = []utilityForm{
	{"ALTER AUTHORIZATION", dialectSQLServer, `ALTER AUTHORIZATION ON [{OBJECT | ASSEMBLY | ASYMMETRIC KEY | CERTIFICATE | CONTRACT | DATABASE | ENDPOINT | FULLTEXT CATALOG | FULLTEXT STOPLIST | MESSAGE TYPE | ROLE | ROUTE | SCHEMA | SEARCH PROPERTY LIST | SERVER ROLE | SERVICE | SYMMETRIC KEY | TYPE | XML SCHEMA COLLECTION} '::'] <name> TO {SCHEMA OWNER | <id>}`},
	{"ALTER QUEUE", dialectSQLServer, `ALTER QUEUE <name> WITH {STATUS = {ON | OFF} | RETENTION = {ON | OFF}
		| ACTIVATION ( {DROP | {STATUS = {ON | OFF} | PROCEDURE_NAME = <name> | MAX_QUEUE_READERS = <num> | EXECUTE AS {SELF | OWNER | <str>}},...} )
		| POISON_MESSAGE_HANDLING ( STATUS = {ON | OFF} )},...`},
	{"ALTER PARTITION SCHEME", dialectSQLServer, `ALTER PARTITION SCHEME <id> NEXT USED [<id>]`},
	{"ALTER PARTITION FUNCTION", dialectSQLServer, `ALTER PARTITION FUNCTION <id> ( ) {SPLIT | MERGE} RANGE ( <expr> )`},
	{"ALTER FULLTEXT INDEX", dialectSQLServer, `ALTER FULLTEXT INDEX ON <name> {ENABLE | DISABLE | SET CHANGE_TRACKING {MANUAL | AUTO | OFF}
		| ADD ( {<id> [TYPE COLUMN <id>] [LANGUAGE <val>] [STATISTICAL_SEMANTICS]},... ) [WITH NO POPULATION]
		| DROP <cols> [WITH NO POPULATION] | ALTER COLUMN <id> {ADD | DROP} STATISTICAL_SEMANTICS [WITH NO POPULATION]
		| START {FULL | INCREMENTAL | UPDATE} POPULATION | {STOP | PAUSE | RESUME} POPULATION
		| SET STOPLIST = {OFF | SYSTEM | <id>} [WITH NO POPULATION]
		| SET SEARCH PROPERTY LIST = {OFF | <id>} [WITH NO POPULATION]}`},
	{"CREATE FULLTEXT CATALOG", dialectSQLServer, `CREATE FULLTEXT CATALOG <id> [ON FILEGROUP <id>] [IN PATH <str>] [WITH ACCENT_SENSITIVITY = {ON | OFF}] [AS DEFAULT] [AUTHORIZATION <id>]`},
	{"DROP FULLTEXT INDEX", dialectSQLServer, `DROP FULLTEXT INDEX ON <name>`},
	{"ALTER SERVER CONFIGURATION", dialectSQLServer, `ALTER SERVER CONFIGURATION SET {PROCESS AFFINITY {CPU = {AUTO | {<num> [TO <num>]},...} | NUMANODE = {<num> [TO <num>]},...}
		| DIAGNOSTICS LOG {ON | OFF | PATH = {<str> | DEFAULT} | MAX_SIZE = {<num> MB | DEFAULT} | MAX_FILES = {<num> | DEFAULT}}
		| FAILOVER CLUSTER PROPERTY {VERBOSELOGGING | SQLDIAGNOSTICSLOGGING | FAILURECONDITIONLEVEL | HEALTHCHECKTIMEOUT} = <num>
		| HADR CLUSTER CONTEXT = {LOCAL | <str>}
		| BUFFER POOL EXTENSION {OFF | ON ( FILENAME = <str> , SIZE = <num> {KB | MB | GB | TB} )}
		| SOFTNUMA {ON | OFF} | MEMORY_OPTIMIZED TEMPDB_METADATA = {ON | OFF}}`},
	{"ALTER AVAILABILITY GROUP", dialectSQLServer, `ALTER AVAILABILITY GROUP <id> {FAILOVER | FORCE_FAILOVER_ALLOW_DATA_LOSS | JOIN [WITH ( CLUSTER_TYPE = {WSFC | EXTERNAL | NONE} )] | OFFLINE
		| {ADD | REMOVE} DATABASE <id>,... | REMOVE REPLICA ON <str>,...
		| {ADD | MODIFY} REPLICA ON {<str> WITH ( {ENDPOINT_URL = <str> | AVAILABILITY_MODE = {SYNCHRONOUS_COMMIT | ASYNCHRONOUS_COMMIT | CONFIGURATION_ONLY}
		| FAILOVER_MODE = {AUTOMATIC | MANUAL | EXTERNAL} | SEEDING_MODE = {AUTOMATIC | MANUAL} | SESSION_TIMEOUT = <num>
		| PRIMARY_ROLE ( {ALLOW_CONNECTIONS = {READ_WRITE | ALL} | READ_ONLY_ROUTING_LIST = {NONE | ( <str>,... )}},... )
		| SECONDARY_ROLE ( {ALLOW_CONNECTIONS = {NO | READ_ONLY | ALL} | READ_ONLY_ROUTING_URL = {NONE | <str>}},... )},... )},...
		| SET ( {AUTOMATED_BACKUP_PREFERENCE = {PRIMARY | SECONDARY_ONLY | SECONDARY | NONE} | FAILURE_CONDITION_LEVEL = <num> | HEALTH_CHECK_TIMEOUT = <num> | DB_FAILOVER = {ON | OFF} | DTC_SUPPORT = {NONE | PER_DB} | REQUIRED_SYNCHRONIZED_SECONDARIES_TO_COMMIT = <num>},... )
		| {GRANT | DENY} CREATE ANY DATABASE | REMOVE LISTENER <str> | RESTART LISTENER <str>
		| ADD LISTENER <str> ( WITH {DHCP [ON ( <str> , <str> )] | IP ( {( <str> [, <str>] )},... )} [, PORT = <num>] )
		| MODIFY LISTENER <str> ( {PORT = <num> | ADD IP ( <str> [, <str>] )} )}`},
	{"ALTER RESOURCE GOVERNOR", dialectSQLServer, `ALTER RESOURCE GOVERNOR {RECONFIGURE | DISABLE | RESET STATISTICS
		| WITH ( {CLASSIFIER_FUNCTION = {NULL | <name>} | MAX_OUTSTANDING_IO_PER_VOLUME = <num>},... )}`},
	{"ALTER WORKLOAD GROUP|CREATE WORKLOAD GROUP", dialectSQLServer, `{ALTER | CREATE} WORKLOAD GROUP <id>
		{WITH ( {IMPORTANCE = {LOW | MEDIUM | HIGH} | {REQUEST_MAX_MEMORY_GRANT_PERCENT | REQUEST_MAX_CPU_TIME_SEC | REQUEST_MEMORY_GRANT_TIMEOUT_SEC | MAX_DOP | GROUP_MAX_REQUESTS | GROUP_MIN_MEMORY_PERCENT | GROUP_MAX_MEMORY_PERCENT | CAP_PERCENTAGE_RESOURCE | MIN_PERCENTAGE_RESOURCE | REQUEST_MIN_RESOURCE_GRANT_PERCENT | REQUEST_MAX_RESOURCE_GRANT_PERCENT | QUERY_EXECUTION_TIMEOUT_SEC} = <num>},... ) [USING <id> [, EXTERNAL <id>]]
		| USING {<id> [, EXTERNAL <id>] | EXTERNAL <id>}}`},
	{"CREATE WORKLOAD GROUP", dialectSQLServer, `CREATE WORKLOAD GROUP <id>`},
	{"ALTER EVENT SESSION", dialectSQLServer, `ALTER EVENT SESSION <id> ON {SERVER | DATABASE} {STATE = {START | STOP}
		| ` + sqlServerEventSessionAction + ` [{[,] ` + sqlServerEventSessionAction + `}]... [` + sqlServerEventSessionOptions + `]
		| ` + sqlServerEventSessionOptions + `}`},
	{"DROP EVENT SESSION", dialectSQLServer, `DROP EVENT SESSION <id> ON {SERVER | DATABASE}`},
	{"ALTER ENDPOINT", dialectSQLServer, `ALTER ENDPOINT <id> {STATE = {STARTED | STOPPED | DISABLED} [` + sqlServerEndpointTCP + `] [` + sqlServerEndpointFor + `]
		| ` + sqlServerEndpointTCP + ` [` + sqlServerEndpointFor + `] | ` + sqlServerEndpointFor + `}`},
	{"ALTER SECURITY POLICY", dialectSQLServer, `ALTER SECURITY POLICY <name> {{ADD | ALTER} {FILTER | BLOCK} PREDICATE <name> ( [<expr>,...] ) ON <name> [AFTER {INSERT | UPDATE} | BEFORE {UPDATE | DELETE}]
		| DROP {FILTER | BLOCK} PREDICATE ON <name> [AFTER {INSERT | UPDATE} | BEFORE {UPDATE | DELETE}]},... [WITH ( STATE = {ON | OFF} )] [{ADD | DROP} NOT FOR REPLICATION]`},
	{"ALTER SECURITY POLICY", dialectSQLServer, `ALTER SECURITY POLICY <name> {WITH ( STATE = {ON | OFF} ) [{ADD | DROP} NOT FOR REPLICATION] | {ADD | DROP} NOT FOR REPLICATION}`},
	{"ALTER CREDENTIAL", dialectSQLServer, `ALTER CREDENTIAL <id> WITH IDENTITY = <str> [, SECRET = <str>]`},
	{"CREATE ASYMMETRIC KEY", dialectSQLServer, `CREATE ASYMMETRIC KEY <id> [AUTHORIZATION <id>] {WITH ALGORITHM = {RSA_512 | RSA_1024 | RSA_2048 | RSA_3072 | RSA_4096}
		| FROM {{FILE | EXECUTABLE FILE} = <str> | ASSEMBLY <id> | PROVIDER <id> [WITH {PROVIDER_KEY_NAME = <str> | CREATION_DISPOSITION = {CREATE_NEW | OPEN_EXISTING}},...]}}
		[ENCRYPTION BY PASSWORD = <str>]`},
	{"ALTER CERTIFICATE", dialectSQLServer, `ALTER CERTIFICATE <id> {REMOVE PRIVATE KEY | WITH ACTIVE FOR BEGIN_DIALOG = {ON | OFF}
		| WITH PRIVATE KEY ( {FILE | DECRYPTION BY PASSWORD | ENCRYPTION BY PASSWORD} = <str> [, {DECRYPTION BY PASSWORD | ENCRYPTION BY PASSWORD} = <str>]... )}`},
	{"CREATE COLUMN MASTER KEY", dialectSQLServer, `CREATE COLUMN MASTER KEY <id> WITH ( KEY_STORE_PROVIDER_NAME = <str> , KEY_PATH = <str> [, ENCLAVE_COMPUTATIONS ( SIGNATURE = <val> )] )`},
	{"ALTER ASSEMBLY", dialectSQLServer, `ALTER ASSEMBLY <id> {FROM {<str> | <val>},... [WITH {PERMISSION_SET = {SAFE | EXTERNAL_ACCESS | UNSAFE} | VISIBILITY = {ON | OFF} | UNCHECKED DATA},...]
		| WITH {PERMISSION_SET = {SAFE | EXTERNAL_ACCESS | UNSAFE} | VISIBILITY = {ON | OFF} | UNCHECKED DATA},...}
		[DROP FILE {ALL | <str>,...}] [ADD FILE FROM {<str> | <val>} [AS <str>]]`},
	{"ALTER ASSEMBLY", dialectSQLServer, `ALTER ASSEMBLY <id> {DROP FILE {ALL | <str>,...} [ADD FILE FROM {<str> | <val>} [AS <str>]] | ADD FILE FROM {<str> | <val>} [AS <str>]}`},
	{"ALTER SERVICE", dialectSQLServer, `ALTER SERVICE <name> {ON QUEUE <name> [( {{ADD | DROP} CONTRACT <id>},... )] | ( {{ADD | DROP} CONTRACT <id>},... )}`},
	{"CREATE ROUTE", dialectSQLServer, `CREATE ROUTE <id> [AUTHORIZATION <id>] WITH {SERVICE_NAME = <str> | BROKER_INSTANCE = <str> | LIFETIME = <num> | ADDRESS = <str> | MIRROR_ADDRESS = <str>},...`},
	{"ALTER MESSAGE TYPE", dialectSQLServer, `ALTER MESSAGE TYPE <id> VALIDATION = {NONE | EMPTY | WELL_FORMED_XML | VALID_XML WITH SCHEMA COLLECTION <name>}`},
	{"ALTER XML SCHEMA COLLECTION", dialectSQLServer, `ALTER XML SCHEMA COLLECTION <name> ADD {<str> | <var>}`},
	{"ALTER EXTERNAL DATA SOURCE", dialectSQLServer, `ALTER EXTERNAL DATA SOURCE <id> SET {LOCATION = <str> | CREDENTIAL = <id> | RESOURCE_MANAGER_LOCATION = <str> | CONNECTION_OPTIONS = <str> | PUSHDOWN = {ON | OFF}},...`},
	{"CREATE BROKER PRIORITY", dialectSQLServer, `CREATE BROKER PRIORITY <id> FOR CONVERSATION [SET ( {CONTRACT_NAME = {ANY | <id>} | LOCAL_SERVICE_NAME = {ANY | <id>} | REMOTE_SERVICE_NAME = {ANY | <str>} | PRIORITY_LEVEL = {DEFAULT | <num>}},... )]`},
	{"DROP DEFAULT", dialectSQLServer, `DROP DEFAULT $IFX <name>,...`},
}

// continuesSQLServerAdministrative recognizes action words that would
// otherwise be read as the start of the next statement in the batch.
func (p *Parser) continuesSQLServerAdministrative(word string, i, start int) bool {
	switch word {
	case "MERGE":
		return p.utilityWord(i+1) == "RANGE" && p.peekTypeAt(i+2-p.currentPos) == models.TokenTypeLParen &&
			p.utilityWord(start+1) == "PARTITION" && p.utilityWord(start+2) == "FUNCTION"
	case "WITH":
		next := p.utilityWord(i + 1)
		if (next == "ACTIVATION" || next == "POISON_MESSAGE_HANDLING") && p.utilityWord(start+1) == "QUEUE" {
			end := p.groupEnd(i + 2)
			return end > i+2 && p.utilityWord(end) != "AS"
		}
	case "DROP":
		return p.utilityWord(i+1) == "EVENT" && p.utilityWord(start+1) == "EVENT" && p.utilityWord(start+2) == "SESSION" &&
			!(p.utilityWord(i+2) == "SESSION" && p.utilityWord(i+4) == "ON")
	case "GRANT", "DENY":
		return i == start+4 && p.utilityWord(i+1) == "CREATE" && p.utilityWord(i+2) == "ANY" && p.utilityWord(start+1) == "AVAILABILITY"
	case "RECONFIGURE":
		return i == start+3 && p.utilityWord(start+1) == "RESOURCE" && p.utilityWord(start+2) == "GOVERNOR"
	}
	return false
}
