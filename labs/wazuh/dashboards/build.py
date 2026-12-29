"""Generate portable saved objects for the Wazuh 4.14 dashboard."""
import json
from pathlib import Path

INDEX = "secureops-alerts-v2"


def encode(value):
    return json.dumps(value, separators=(",", ":"))


def build():
    objects = []
    fields = {"timestamp": "date", "rule.id": "string", "rule.level": "number",
              "rule.description": "string", "agent.name": "string", "data.endpoint": "string",
              "data.actor": "string", "data.win.system.computer": "string",
              "data.win.system.eventID": "string", "data.win.eventdata.image": "string",
              "data.win.eventdata.destinationIp": "ip", "data.win.eventdata.targetFilename": "string",
              "syscheck.event": "string", "syscheck.path": "string", "syscheck.sha256_after": "string"}
    schema = [dict(name=k, type=v, searchable=True, aggregatable=True, readFromDocValues=True)
              for k, v in fields.items()]
    objects.append(dict(type="index-pattern", id=INDEX, references=[], attributes=dict(
        title="wazuh-alerts-*", timeFieldName="timestamp", fields=encode(schema))))
    ref = "kibanaSavedObjectMeta.searchSourceJSON.index"

    def dashboard(slug, title, filters, columns):
        panels, refs = [], []
        for n, (label, query) in enumerate(filters):
            source = dict(indexRefName=ref, query=dict(language="lucene", query=query), filter=[])
            attrs = dict(title=label, kibanaSavedObjectMeta=dict(searchSourceJSON=encode(source)))
            kind = "search" if n == 3 else "visualization"
            key = f"secureops-{slug}-{n}"
            if kind == "search":
                attrs.update(columns=columns, sort=[["timestamp", "desc"]])
            else:
                attrs.update(uiStateJSON="{}", visState=encode(dict(title=label, type="metric",
                    params=dict(addTooltip=True, addLegend=False, metric=dict(
                        percentageMode=False, style=dict(fontSize=42), metricColorMode="None",
                        labels=dict(show=True), colorsRange=[dict(**{"from":0},to=10000)])),
                    aggs=[dict(id="1", enabled=True, type="count", schema="metric",
                               params=dict(customLabel=label))])))
            objects.append(dict(id=key, type=kind, attributes=attrs,
                                references=[dict(type="index-pattern", id=INDEX, name=ref)]))
            name = f"panel_{n}"
            refs.append(dict(name=name, type=kind, id=key))
            grid = dict(x=n*16 if n<3 else 0, y=0 if n<3 else 8,
                        w=16 if n<3 else 48, h=8 if n<3 else 22, i=str(n+1))
            panels.append(dict(panelIndex=str(n+1), gridData=grid, panelRefName=name,
                               embeddableConfig={}, version="7.10.2"))
        objects.append(dict(type="dashboard", id=f"secureops-{slug}", references=refs, attributes=dict(
            title=title, panelsJSON=encode(panels), optionsJSON=encode(dict(useMargins=True,hidePanelTitles=False)),
            timeRestore=False, description="SecureOps training views. Counts represent matching alerts.",
            kibanaSavedObjectMeta=dict(searchSourceJSON=encode(dict(query=dict(language="lucene",query=""),filter=[]))))))

    dashboard("endpoint", "SecureOps | Process and network evidence", [
        ("Process starts", "rule.id:110111"), ("Outbound connections", "rule.id:110113"),
        ("File creates", "rule.id:110115"), ("Sysmon evidence", "rule.id:(110111 OR 110113 OR 110115)")],
        ["data.win.system.computer","data.win.system.eventID","data.win.eventdata.image",
         "data.win.eventdata.destinationIp","data.win.eventdata.targetFilename"])
    dashboard("integrity", "SecureOps | File integrity", [
        ("Added", "rule.id:554"), ("Modified", "rule.id:550"), ("Deleted", "rule.id:553"),
        ("Changes by path", "rule.id:(554 OR 550 OR 553)")],
        ["agent.name","syscheck.path","syscheck.event","syscheck.sha256_after"])
    dashboard("identity", "SecureOps | Identity and audit", [
        ("Account creation", "rule.id:110101 OR data.win.system.eventID:4720"),
        ("Admin additions", 'rule.id:110102 OR (data.win.system.eventID:4732 AND data.win.eventdata.targetSid:"S-1-5-32-544")'),
        ("Audit cleared", "rule.id:110103 OR data.win.system.eventID:1102"),
        ("Account and audit events", "rule.id:(110101 OR 110102 OR 110103) OR data.win.system.eventID:(4720 OR 4732 OR 1102)")],
        ["rule.description","data.endpoint","data.actor","data.win.system.computer","agent.name"])
    return "".join(encode(o)+"\n" for o in objects)


if __name__ == "__main__":
    Path(__file__).with_name("secureops.ndjson").write_text(build())
