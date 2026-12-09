# Multi-account demo: an AWS landing zone

Five accounts, two regions, two peered transit gateways, centralized inspection behind a gateway load balancer,
centralized egress, two VPNs and Direct Connect. About 40 hosts and 19 security groups. A few mistakes are planted
for the walks to find.

```
norn routes build tests/fixtures/routes/multi-account/captures --open
.venv/bin/python tests/fixtures/routes/multi-account/make_captures.py   # rewrite the captures (same files every time)
```

The files in `captures/` are in the format `norn routes collect` writes, one per account and region. The network is
invented: `make_captures.py` writes it directly, with ids derived from names, because no emulator can do
cross-account transit gateways, gateway load balancers or VPN tunnel details. `tests/test_routes_multi_account.py`
checks that every walk below ends the way this file says.

## The landing zone

| Account | Region | What's there |
|---|---|---|
| network | us-east-1 | **core-use1** transit gateway: route tables `prod-rt`, `nonprod-rt`, `shared-rt`, `firewall-rt`, `edge-rt`. **egress** VPC (10.100.0.0/22): NAT gateway per zone, internet gateway. VPN **dc1-vpn** to datacenter 1 (BGP, 172.16.0.0/16), VPN **branch-nyc-vpn** (static, 192.168.50.0/24), Direct Connect **dx-dc2** (172.20.0.0/16) |
| network | us-west-2 | **core-usw2** transit gateway, peered with core-use1 |
| security | us-east-1 | **inspection** VPC (10.101.0.0/22): gateway load balancer `fw-gwlb`, firewalls `fw-vm-a` and `fw-vm-b`, GWLB endpoints per zone |
| shared-services | us-east-1 | **shared** VPC (10.3.0.0/16): domain controllers, Route 53 Resolver, 7 interface endpoints, `artifactory-nlb`, peering to a vendor's VPC |
| prod | us-east-1 | **prod** VPC (10.10.0.0/16): public `prod-web-nlb`, internal `prod-api-alb`, web and API instances, RDS, Lambda, S3 gateway endpoint |
| prod | us-west-2 | **prod-dr** VPC (10.20.0.0/16) |
| dev | us-east-1 | **dev** VPC (10.30.0.0/16 and IPv6): CI server, EKS nodes, `dev-ingress-nlb`, RDS; IPv6 out through an egress-only gateway |

The design: every spoke route table sends everything to the inspection VPC. After the firewalls, `firewall-rt` knows
every spoke, the datacenters and the other region, and sends the rest to egress. Traffic coming in from the edge
(egress return, VPNs, Direct Connect, us-west-2) is sent to inspection first.

## What to try

Type an address in the search box. The side panel shows **what owns it** (instance, load balancer, endpoint, RDS…)
and every table's best route to it. Select a host and press **Walk**: the walk starts in its subnet's route table,
and ends with the `norn trace run` command that would ask the devices whether the flow is allowed. From a terminal,
`--from` takes host names too:

```
norn routes lookup 10.10.20.50 tests/fixtures/routes/multi-account/captures --from dev-jenkins
```

A walk reads route tables only: "local" means the routes reach the destination's network, not that a firewall or a
security group would let the flow through.

| From | To | What you see |
|---|---|---|
| prod-web-1 | 10.30.10.80 (dev's RDS) | **local** in dev, through the firewalls: prod-rt → inspection → GWLB endpoint → firewall-rt → dev. Two paths, one per zone |
| dev-jenkins | 10.10.20.50 (prod's RDS) | **local in prod after three tables, with no firewall**. See finding 1 |
| prod-api-1 | 10.20.10.31 (dr-api-1) | local in us-west-2: inspection, then the TGW peering, then `peer-rt` |
| dr-api-1 | 10.3.1.10 (ad-dc-1) | the way back: through the peering, inspected in us-east-1 |
| prod-api-1 | 8.8.8.8 | leaves through `egress-igw`: inspection, then a NAT gateway (four paths: two zones twice) |
| dev-rt | 172.16.10.5 | leaves into `dc1-vpn`; select the VPN to see its tunnels |
| shared-app-rt | 172.20.1.1 / 192.168.50.10 | leaves through Direct Connect `dx-dc2` / the branch VPN |
| ad-dc-1 | 10.200.1.1 | leaves over the `vendor-analytics` peering, into an account that wasn't collected |
| prod-api-1 | 52.216.10.10 | to S3 through the gateway endpoint (the prefix list is expanded) |
| dev-jenkins | 2001:4860:4860::8888 | IPv6 leaves through `dev-eigw` |

## The planted findings

1. **dev reaches prod without passing the firewalls.** Someone enabled propagation of the prod attachment into
   `nonprod-rt`, so 10.10.0.0/16 there beats the default route to inspection. prod → dev is inspected, dev → prod
   is not: asymmetric, so a stateful firewall would also drop prod's replies. Compare the two walks above. Whether
   the database's security group would stop dev-jenkins is a question for `norn trace run`, which evaluates it.

2. **A private range nobody routes loops.** Walk to 10.77.1.1 from `prod-app-rt`. `firewall-rt` sends it to egress,
   the egress VPC sends 10.0.0.0/8 back to the transit gateway, and `edge-rt` sends it to inspection again. The usual
   fix is a 10.0.0.0/8 blackhole in `firewall-rt`, below the specific routes.
3. **A stale route.** `prod-data-rt` still sends 172.31.0.0/16 to a peering deleted long ago (blackhole). Walk to
   172.31.4.4 from it.
4. **A retired range.** 10.99.0.0/16 is blackholed in `firewall-rt`: anything sent there is dropped after inspection.
5. **A VPN tunnel is down.** Select `dc1-vpn`: tunnel 2 (169.254.21.4/30) is DOWN, so the datacenter has one path.
6. **SSH open to any address** on the CI server (`dev-ci` allows tcp 22 from 0.0.0.0/0). The routes page names the
   security group but does not show rules; `norn trace run` evaluates it, and Norn's AWS map lists its rules.
