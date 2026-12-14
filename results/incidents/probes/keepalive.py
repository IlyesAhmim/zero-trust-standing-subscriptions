import http.client, json, sys, time
n = int(sys.argv[1]); mode = sys.argv[2]
body = json.dumps({"id": "urn:ngsi-ld:KaProbe:1", "type": "KaProbe", "v": {"type": "Property", "value": 0}}).encode()
c = http.client.HTTPConnection("orion", 1026, timeout=5)
c.request("POST", "/ngsi-ld/v1/entities", body, {"Content-Type": "application/json"}); r = c.getresponse(); r.read(); print("create", r.status)
ok = 0
for i in range(n):
    if mode == "fresh":
        c.close(); c = http.client.HTTPConnection("orion", 1026, timeout=5)
    try:
        c.request("PATCH", "/ngsi-ld/v1/entities/urn:ngsi-ld:KaProbe:1/attrs", json.dumps({"v": {"type": "Property", "value": i}}).encode(), {"Content-Type": "application/json"})
        r = c.getresponse(); r.read(); ok += r.status == 204
    except Exception as e:
        print("failed at request", i, repr(e)); break
print("mode", mode, "ok", ok, "of", n)
