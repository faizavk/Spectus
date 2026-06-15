import networkx as nx
from typing import List, Dict
import json, os

GRAPH_PATH = "./data/scam_graph.json"
_graph = None

SCAM_FAMILIES = {
    "lottery_scam": {"color": "#FF6B6B", "description": "Lottery & Prize Fraud"},
    "kyc_scam": {"color": "#4ECDC4", "description": "KYC & Bank Fraud"},
    "job_scam": {"color": "#45B7D1", "description": "Fake Job Offers"},
    "delivery_scam": {"color": "#96CEB4", "description": "Delivery & Customs Fraud"},
    "otp_scam": {"color": "#FFEAA7", "description": "OTP & Identity Theft"},
    "investment_scam": {"color": "#DDA0DD", "description": "Investment Fraud"},
    "utility_scam": {"color": "#98D8C8", "description": "Utility Bill Scam"},
    "tax_scam": {"color": "#F7DC6F", "description": "Tax Refund Fraud"},
    "impersonation_scam": {"color": "#BB8FCE", "description": "Impersonation Fraud"},
    "task_scam": {"color": "#82E0AA", "description": "Task-Based Fraud"},
    "digital_arrest_scam": {"color": "#FF0040", "description": "Digital Arrest Scam"},
    "banking_scam": {"color": "#5DADE2", "description": "Banking Fraud"},
    "prize_scam": {"color": "#F0B27A", "description": "Prize & Lucky Draw"},
    "unknown": {"color": "#BFC9CA", "description": "Unknown / Other"}
}

def get_graph():
    global _graph
    if _graph is None:
        _graph = nx.Graph()
        for family, meta in SCAM_FAMILIES.items():
            _graph.add_node(family, type="family", **meta)
    return _graph

def add_scam_to_graph(scam_id: str, category: str, content_preview: str):
    G = get_graph()
    if category not in SCAM_FAMILIES:
        category = "unknown"
    G.add_node(scam_id, type="report", preview=content_preview[:50], category=category)
    G.add_edge(scam_id, category, weight=1.0)
    _save_graph(G)

def get_graph_data() -> Dict:
    G = get_graph()
    nodes, edges = [], []
    for node, data in G.nodes(data=True):
        nd = {"id": node, **data}
        nd["size"] = 20 if data.get("type") == "family" else 8
        if data.get("type") != "family":
            nd["color"] = SCAM_FAMILIES.get(data.get("category", "unknown"), SCAM_FAMILIES["unknown"])["color"]
        nodes.append(nd)
    for u, v, data in G.edges(data=True):
        edges.append({"source": u, "target": v, **data})
    family_stats = {}
    for family in SCAM_FAMILIES:
        count = len([n for n, d in G.nodes(data=True) if d.get("type") == "report" and d.get("category") == family])
        family_stats[family] = {"count": count, **SCAM_FAMILIES[family]}
    return {"nodes": nodes, "edges": edges, "family_stats": family_stats,
            "total_nodes": G.number_of_nodes(), "total_edges": G.number_of_edges()}

def _save_graph(G: nx.Graph):
    try:
        with open(GRAPH_PATH, "w") as f:
            json.dump(nx.node_link_data(G), f)
    except Exception as e:
        print(f"Graph save error: {e}")

def get_scam_family_summary() -> List[Dict]:
    G = get_graph()
    summary = []
    for family, meta in SCAM_FAMILIES.items():
        count = len([n for n, d in G.nodes(data=True) if d.get("type") == "report" and d.get("category") == family])
        summary.append({"family": family, "description": meta["description"], "color": meta["color"], "count": count})
    return sorted(summary, key=lambda x: x["count"], reverse=True)
