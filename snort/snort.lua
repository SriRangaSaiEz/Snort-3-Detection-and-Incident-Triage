-- Snort 3 config for reading captures. Started by scripts/run_snort.sh, which sets
-- LAB_HOME_NET, LAB_AUTOMATION_HOST, LAB_SNORT_ETC, LAB_ROOT and LAB_RULESET.

HOME_NET = os.getenv('LAB_HOME_NET')
-- "any", because the lab attacker sits on the same subnet as the server.
EXTERNAL_NET = 'any'

include(os.getenv('LAB_SNORT_ETC') .. '/snort_defaults.lua')

-- Captures taken on the sending machine often hold unfinished checksums, because the
-- network card fills them in later. Snort would skip those packets without a word.
network = { checksum_eval = 'none' }

stream = {}
stream_ip = {}
stream_tcp = {}
stream_udp = {}
http_inspect = {}
ssh = {}
ftp_server = default_ftp_server
ftp_client = {}
ftp_data = {}
wizard = default_wizard

-- On other ports the wizard works out the protocol from the content. The "service"
-- line then hands HTTP to the HTTP inspector. Without it, odd-port HTTP is missed.
binder =
{
    { when = { proto = 'tcp', ports = '21', role = 'server' }, use = { type = 'ftp_server' } },
    { when = { proto = 'tcp', ports = '22', role = 'server' }, use = { type = 'ssh' } },
    { when = { proto = 'tcp', ports = '80 8080', role = 'server' }, use = { type = 'http_inspect' } },
    { when = { service = 'http' }, use = { type = 'http_inspect' } },
    { use = { type = 'wizard' } },
}

-- Used by the SSH rule in rules/local.rules.
default_variables.nets.AUTOMATION_HOST = os.getenv('LAB_AUTOMATION_HOST')

classifications = default_classifications
references = default_references

local ruleset = os.getenv('LAB_RULESET')
local rule_files = { baseline = 'baseline.rules', tuned = 'local.rules' }
ips =
{
    include = os.getenv('LAB_ROOT') .. '/rules/' .. rule_files[ruleset],
    variables = default_variables,
}

-- baseline.lua or tuned.lua
include(os.getenv('LAB_ROOT') .. '/snort/' .. ruleset .. '.lua')

alert_json =
{
    file = true,
    fields = 'seconds timestamp proto src_addr src_port dst_addr dst_port gid sid rev msg class priority service pkt_num',
}
