import React, { useMemo, useState } from 'react';
import type { Complaint, DomainRecord, GraphEdge, GraphNode, Indicator, WebsiteInspectionRecord } from '../../types/cybertrace';
import { buildCorrelationRelationships } from '../../utils/intelligence';
import { SeverityIndicator, StatusTag } from '../ui/BadgesAndControls';

interface ConnectionDetectionViewProps {
  complaints: Complaint[];
  domains: DomainRecord[];
  indicators: Indicator[];
  inspections?: WebsiteInspectionRecord[];
}

const NODE_COLORS: Record<GraphNode['type'], { fill: string; stroke: string; label: string }> = {
  case: { fill: '#183153', stroke: '#183153', label: 'Case' },
  domain: { fill: '#FFFFFF', stroke: '#356A9A', label: 'Domain' },
  ip: { fill: '#FBECEC', stroke: '#9B2C2C', label: 'Shared IP' },
  upi: { fill: '#FDF5E6', stroke: '#8F5A0B', label: 'UPI Handle' },
  phone: { fill: '#EBF5EF', stroke: '#1F6E4A', label: 'Phone' },
  registrar: { fill: '#EDF2F7', stroke: '#52677F', label: 'Registrar' },
};

export function ConnectionDetectionView({
  complaints,
  domains,
  indicators,
  inspections = [],
}: ConnectionDetectionViewProps) {
  const [filterType, setFilterType] = useState<'All' | GraphNode['type']>('All');

  // Live 11-type correlation relationships distinguishing Possible Connection vs Confirmed Common Ownership
  const correlations = useMemo(
    () => buildCorrelationRelationships({ domains, indicators, inspections }),
    [domains, indicators, inspections]
  );

  // Build dynamic SVG link graph strictly from real database records (never hardcoded mock nodes)
  const { nodes, edges } = useMemo(() => {
    const builtNodes: GraphNode[] = [];
    const builtEdges: GraphEdge[] = [];
    const nodeMap = new Map<string, GraphNode>();

    const addNode = (n: GraphNode) => {
      if (!nodeMap.has(n.id)) {
        nodeMap.set(n.id, n);
        builtNodes.push(n);
      }
      return nodeMap.get(n.id)!;
    };

    const caseSlice = complaints.slice(0, 4);
    caseSlice.forEach((c, idx) => {
      addNode({
        id: `case-${c.id}`,
        label: c.id,
        type: 'case',
        risk: c.severity,
        x: 130,
        y: caseSlice.length === 1 ? 195 : 80 + idx * (230 / Math.max(1, caseSlice.length - 1)),
        details: `${c.title} · ${c.category} · Loss INR ${c.amountInr.toLocaleString('en-IN')}`,
      });
    });

    const domainSlice = domains.slice(0, 4);
    domainSlice.forEach((d, idx) => {
      const domNode = addNode({
        id: `dom-${d.domain}`,
        label: d.domain.slice(0, 26),
        type: 'domain',
        risk: d.riskLevel,
        x: 390,
        y: domainSlice.length === 1 ? 195 : 80 + idx * (230 / Math.max(1, domainSlice.length - 1)),
        details: `Domain ${d.domain} · Registrar: ${d.registrar || 'Unavailable'} · IP: ${d.ipAddress || 'Unavailable'}`,
      });
      d.caseIds.forEach((cid) => {
        if (nodeMap.has(`case-${cid}`)) {
          builtEdges.push({
            source: `case-${cid}`,
            target: domNode.id,
            relation: 'Associated case domain',
            strength: 'Strong',
          });
        }
      });
      if (d.ipAddress && d.ipAddress !== 'Unavailable') {
        const ipId = `ip-${d.ipAddress}`;
        if (!nodeMap.has(ipId)) {
          addNode({
            id: ipId,
            label: d.ipAddress,
            type: 'ip',
            risk: d.riskLevel,
            x: 660,
            y: 120 + (builtNodes.filter((n) => n.type === 'ip').length) * 85,
            details: `Hosting IP ${d.ipAddress} (${d.hostingProvider || 'Unavailable'})`,
          });
        }
        builtEdges.push({
          source: domNode.id,
          target: ipId,
          relation: 'DNS A record',
          strength: 'Moderate',
        });
      }
    });

    // Add shared indicators (UPI / Phone / Email) appearing across >= 2 cases or first 3 unique IOCs
    const byKey = new Map<string, { type: Indicator['type']; value: string; cases: Set<string> }>();
    for (const ind of indicators) {
      if (ind.type !== 'UPI ID' && ind.type !== 'Phone') continue;
      const key = `${ind.type}:${ind.value.toLowerCase()}`;
      const existing = byKey.get(key) || { type: ind.type, value: ind.value, cases: new Set<string>() };
      existing.cases.add(ind.caseId);
      byKey.set(key, existing);
    }
    const sharedIocs = Array.from(byKey.values())
      .sort((a, b) => b.cases.size - a.cases.size)
      .slice(0, 3);
    sharedIocs.forEach((ioc, idx) => {
      const iocType: GraphNode['type'] = ioc.type === 'UPI ID' ? 'upi' : 'phone';
      const iocId = `${iocType}-${ioc.value.toLowerCase()}`;
      addNode({
        id: iocId,
        label: ioc.value.slice(0, 22),
        type: iocType,
        risk: ioc.cases.size >= 2 ? 'High' : 'Medium',
        x: 660,
        y: Math.min(340, 220 + idx * 65),
        details: `${ioc.type} "${ioc.value}" observed across ${ioc.cases.size} case(s): ${Array.from(ioc.cases).join(', ')}`,
      });
      ioc.cases.forEach((cid) => {
        if (nodeMap.has(`case-${cid}`)) {
          builtEdges.push({
            source: `case-${cid}`,
            target: iocId,
            relation: ioc.cases.size >= 2 ? `Shared ${ioc.type}` : `Extracted ${ioc.type}`,
            strength: ioc.cases.size >= 2 ? 'Strong' : 'Moderate',
          });
        }
      });
    });

    return { nodes: builtNodes, edges: builtEdges };
  }, [complaints, domains, indicators]);

  const [selectedNodeId, setSelectedNodeId] = useState<string>('');
  const selectedNode = nodes.find((n) => n.id === selectedNodeId) || nodes[0] || null;

  const connectedEdges = useMemo(
    () =>
      selectedNode
        ? edges.filter((e) => e.source === selectedNode.id || e.target === selectedNode.id)
        : [],
    [edges, selectedNode]
  );

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-semibold text-[#183153] tracking-tight">
          Connection Detection
        </h1>
        <p className="text-sm text-[#697586] mt-1">
          Infrastructure correlation graph built strictly from stored complaints, extracted indicators, and domain intelligence records.
        </p>
      </div>

      {nodes.length === 0 ? (
        <div className="ct-card p-10 text-center space-y-2">
          <h2 className="text-base font-semibold text-[#183153]">
            No data available for link correlation
          </h2>
          <p className="text-sm text-[#697586] max-w-lg mx-auto">
            Upload actual NCRP complaint files and run investigations to correlate shared domains, IPs, phones, and payment identifiers across cases.
          </p>
        </div>
      ) : (
        <div className="grid grid-cols-1 xl:grid-cols-3 gap-6">
          {/* Link Graph Canvas */}
          <div className="ct-card xl:col-span-2 flex flex-col overflow-hidden">
            <div className="px-5 py-3.5 border-b border-[#DCE3EA] flex flex-wrap items-center justify-between gap-3 bg-[#F9FAFC]">
              <h2 className="text-sm font-semibold text-[#183153]">
                Database Entity Link Graph ({nodes.length} node(s))
              </h2>
              <div className="flex flex-wrap items-center gap-1.5">
                {(['All', 'case', 'domain', 'ip', 'phone', 'upi'] as const).map((t) => (
                  <button
                    key={t}
                    type="button"
                    onClick={() => setFilterType(t)}
                    className={`px-2.5 py-1 text-xs font-medium rounded border transition-colors cursor-pointer ${
                      filterType === t
                        ? 'bg-[#183153] text-white border-[#183153]'
                        : 'bg-white text-[#52677F] border-[#DCE3EA] hover:bg-[#F5F7FA]'
                    }`}
                  >
                    {t === 'All' ? 'All Nodes' : NODE_COLORS[t].label}
                  </button>
                ))}
              </div>
            </div>

            <div className="p-4 bg-white overflow-x-auto">
              <svg
                viewBox="0 0 900 390"
                className="w-full min-w-[680px] h-auto"
                role="img"
                aria-label="Infrastructure link analysis diagram"
              >
                <g stroke="#EEF2F6" strokeWidth="1">
                  <line x1="0" y1="195" x2="900" y2="195" />
                  <line x1="390" y1="0" x2="390" y2="390" />
                  <line x1="660" y1="0" x2="660" y2="390" />
                </g>

                {edges.map((edge, idx) => {
                  const src = nodes.find((n) => n.id === edge.source);
                  const tgt = nodes.find((n) => n.id === edge.target);
                  if (!src || !tgt) return null;
                  const isHighlighted =
                    selectedNode && (src.id === selectedNode.id || tgt.id === selectedNode.id);
                  return (
                    <g key={idx}>
                      <line
                        x1={src.x}
                        y1={src.y}
                        x2={tgt.x}
                        y2={tgt.y}
                        stroke={isHighlighted ? '#183153' : '#C5D0DC'}
                        strokeWidth={isHighlighted ? 2.2 : 1.4}
                        strokeDasharray={edge.strength === 'Moderate' ? '5 4' : undefined}
                      />
                    </g>
                  );
                })}

                {nodes.map((node) => {
                  const style = NODE_COLORS[node.type];
                  const isSelected = selectedNode?.id === node.id;
                  const dimmed = filterType !== 'All' && node.type !== filterType;
                  const textColor = node.type === 'case' ? '#FFFFFF' : '#263445';
                  const boxWidth = Math.max(118, node.label.length * 6.8 + 20);
                  return (
                    <g
                      key={node.id}
                      transform={`translate(${node.x}, ${node.y})`}
                      opacity={dimmed ? 0.3 : 1}
                      onClick={() => setSelectedNodeId(node.id)}
                      className="cursor-pointer"
                    >
                      <rect
                        x={-boxWidth / 2}
                        y={-22}
                        width={boxWidth}
                        height={44}
                        rx={6}
                        fill={style.fill}
                        stroke={isSelected ? '#183153' : style.stroke}
                        strokeWidth={isSelected ? 2.5 : 1.4}
                      />
                      <text
                        y={-4}
                        textAnchor="middle"
                        fontSize="9.5"
                        fontWeight="600"
                        fill={node.type === 'case' ? '#C9D9E8' : '#697586'}
                      >
                        {style.label}
                      </text>
                      <text
                        y={11}
                        textAnchor="middle"
                        fontSize="11"
                        fontFamily="IBM Plex Mono, monospace"
                        fontWeight="600"
                        fill={textColor}
                      >
                        {node.label}
                      </text>
                    </g>
                  );
                })}
              </svg>
            </div>

          <div className="px-5 py-3 border-t border-[#DCE3EA] bg-[#F9FAFC] flex flex-wrap items-center gap-4 text-xs text-[#52677F]">
            <span>Solid line: strong verified link</span>
            <span aria-hidden="true">·</span>
            <span>Dashed line: moderate administrative link</span>
            <span aria-hidden="true">·</span>
            <span>Click any node to inspect relationships</span>
          </div>
        </div>

        {/* Relationship Inspector */}
        {selectedNode && (
          <div className="ct-card p-5 space-y-4">
            <div className="pb-3 border-b border-[#DCE3EA]">
              <div className="text-xs font-medium text-[#697586]">
                Selected Entity · {NODE_COLORS[selectedNode.type].label}
              </div>
              <div className="flex items-start justify-between gap-2 mt-1">
                <h3 className="font-mono text-sm font-semibold text-[#183153] break-all">
                  {selectedNode.label}
                </h3>
                <SeverityIndicator level={selectedNode.risk} />
              </div>
            </div>

            <p className="text-sm text-[#263445] leading-relaxed">
              {selectedNode.details}
            </p>

            <div className="pt-2 border-t border-[#DCE3EA]">
              <h4 className="text-xs font-semibold text-[#52677F] mb-2.5">
                Connected Relationships ({connectedEdges.length})
              </h4>
              {connectedEdges.length === 0 ? (
                <p className="text-xs text-[#697586]">No cross-case edges linked to this node yet.</p>
              ) : (
                <ul className="space-y-2">
                  {connectedEdges.map((edge, idx) => {
                    const otherId =
                      edge.source === selectedNode.id ? edge.target : edge.source;
                    const other = nodes.find((n) => n.id === otherId);
                    if (!other) return null;
                    return (
                      <li key={idx}>
                        <button
                          type="button"
                          onClick={() => setSelectedNodeId(other.id)}
                          className="w-full text-left p-2.5 rounded border border-[#DCE3EA] bg-[#F9FAFC] hover:bg-[#EDF2F7] transition-colors cursor-pointer"
                        >
                          <div className="font-mono text-xs font-medium text-[#183153]">
                            {other.label}
                          </div>
                          <div className="text-[11px] text-[#697586] mt-0.5">
                            {edge.relation} · {edge.strength} match
                          </div>
                        </button>
                      </li>
                    );
                  })}
                </ul>
              )}
            </div>
          </div>
        )}
      </div>
      )}

      {/* Live Multi-Signal Correlation Matrix */}
      <div className="ct-card overflow-hidden">
        <div className="px-5 py-4 border-b border-[#DCE3EA]">
          <h2 className="text-sm font-semibold text-[#183153]">
            Cross-Case Correlation Matrix ({correlations.length} relationship(s))
          </h2>
          <p className="text-xs text-[#697586] mt-0.5">
            Covers exact/lookalike domains, hosting IPs, nameservers, SSL certificates, historical IPs, phones, emails, UPI/payment IDs, and payment gateways. Shared infrastructure is labeled <strong>Possible Connection</strong> rather than confirmed ownership.
          </p>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full border-collapse">
            <thead>
              <tr>
                <th className="ct-th">Relationship Type</th>
                <th className="ct-th">Matching Indicator</th>
                <th className="ct-th">Source</th>
                <th className="ct-th">Linked Cases</th>
                <th className="ct-th">Determination</th>
                <th className="ct-th">Explanation</th>
              </tr>
            </thead>
            <tbody>
              {correlations.length === 0 ? (
                <tr>
                  <td colSpan={6} className="ct-td py-8 text-center text-sm text-[#697586]">
                    No cross-case correlations detected yet.
                  </td>
                </tr>
              ) : (
                correlations.map((row) => (
                  <tr key={row.id} className="hover:bg-[#F9FAFC]">
                    <td className="ct-td text-xs font-medium text-[#183153] whitespace-nowrap">
                      {row.relationshipType}
                    </td>
                    <td className="ct-td font-mono text-xs text-[#356A9A] break-all">
                      {row.matchingIndicator}
                    </td>
                    <td className="ct-td text-xs text-[#697586] whitespace-nowrap">
                      {row.source}
                    </td>
                    <td className="ct-td font-mono text-xs text-[#263445] whitespace-nowrap">
                      {row.linkedCases.join(', ')}
                    </td>
                    <td className="ct-td whitespace-nowrap">
                      <StatusTag
                        status={row.confidenceLabel}
                        tone={row.confidenceLabel === 'Confirmed Common Ownership' ? 'danger' : 'warning'}
                      />
                    </td>
                    <td className="ct-td text-xs text-[#52677F] min-w-[240px]">
                      {row.explanation}
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
