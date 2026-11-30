import React, { useEffect, useRef, useCallback } from 'react';
import ForceGraph3D from 'react-force-graph-3d';
import * as THREE from 'three';
import { SwarmNode, SwarmLink, NodeStatus } from '../types/swarm';

interface ForceGraph3DViewProps {
  width: number;
  height: number;
  graphData: { nodes: SwarmNode[]; links: SwarmLink[] };
  stateTimestamp: number;
  onNodeSelect: (node: SwarmNode | null) => void;
  fitSignal: number;
}

const STATUS_COLORS: Record<NodeStatus, string> = {
  NORMAL: '#38C69D',
  PROBED: '#E8A838',
  COMPROMISED: '#EF5B5B',
  MUTATING: '#E8A838',
  BUBBLE_DECOY: '#9F7AEA',
};

const threeGeoCache = new Map<string, THREE.SphereGeometry>();
const threeMatCache = new Map<string, THREE.MeshLambertMaterial>();

function getPooledThreeAssets(status: NodeStatus) {
  const isCompromised = status === 'COMPROMISED';
  const isDecoy = status === 'BUBBLE_DECOY';
  const radius = isCompromised ? 7.2 : isDecoy ? 5.2 : 4.6;
  const geoKey = String(radius);

  let geometry = threeGeoCache.get(geoKey);
  if (!geometry) {
    geometry = new THREE.SphereGeometry(radius, 18, 18);
    threeGeoCache.set(geoKey, geometry);
  }

  let material = threeMatCache.get(status);
  if (!material) {
    const hex = STATUS_COLORS[status] || STATUS_COLORS.NORMAL;
    material = new THREE.MeshLambertMaterial({
      color: new THREE.Color(hex),
      emissive: new THREE.Color(hex),
      emissiveIntensity: isCompromised ? 0.55 : isDecoy ? 0.45 : 0.2,
    });
    threeMatCache.set(status, material);
  }

  return { geometry, material };
}

export const ForceGraph3DView: React.FC<ForceGraph3DViewProps> = ({
  width,
  height,
  graphData,
  stateTimestamp,
  onNodeSelect,
  fitSignal,
}) => {
  const fgRef = useRef<any>(null);

  useEffect(() => {
    if (fgRef.current?.refresh) {
      fgRef.current.refresh();
    }
  }, [stateTimestamp]);

  useEffect(() => {
    if (fitSignal > 0 && fgRef.current?.zoomToFit) {
      fgRef.current.zoomToFit(350, 45);
    }
  }, [fitSignal]);

  useEffect(() => {
    if (!fgRef.current) return;
    try {
      const scene = fgRef.current.scene?.();
      if (scene && !scene.userData.hasSwarmLights) {
        const ambientLight = new THREE.AmbientLight(0xffffff, 0.85);
        const dirLight = new THREE.DirectionalLight(0xffffff, 1.0);
        dirLight.position.set(120, 220, 260);
        scene.add(ambientLight);
        scene.add(dirLight);
        scene.userData.hasSwarmLights = true;
      }
      const linkForce = fgRef.current.d3Force?.('link');
      if (linkForce?.distance) {
        linkForce.distance((link: any) => (link.type === 'BUBBLE_LINK' ? 26 : 52));
      }
    } catch {
      // Scene initialization fallback
    }
  }, []);

  const nodeThreeObject = useCallback((node: any) => {
    const { geometry, material } = getPooledThreeAssets(node.status || 'NORMAL');
    return new THREE.Mesh(geometry, material);
  }, []);

  return (
    <ForceGraph3D
      ref={fgRef}
      width={width}
      height={height}
      graphData={graphData}
      backgroundColor="#0D1015"
      warmupTicks={12}
      cooldownTicks={30}
      d3AlphaDecay={0.12}
      d3VelocityDecay={0.5}
      nodeThreeObject={nodeThreeObject}
      nodeLabel={(node: any) => `${node.id} (${node.ip}) · ${node.status}`}
      onNodeClick={(node: any) => onNodeSelect(node)}
      onBackgroundClick={() => onNodeSelect(null)}
      linkColor={(link: any) => (link.type === 'BUBBLE_LINK' ? '#9F7AEA' : '#26303E')}
      linkWidth={(link: any) => (link.type === 'BUBBLE_LINK' ? 2.0 : 1.0)}
      linkDirectionalParticles={(link: any) => (link.traffic_intensity > 0.55 ? 1 : 0)}
      linkDirectionalParticleSpeed={0.025}
      linkDirectionalParticleWidth={2}
      linkDirectionalParticleColor={(link: any) =>
        link.type === 'BUBBLE_LINK' ? '#9F7AEA' : '#E8A838'
      }
      enableNodeDrag={true}
    />
  );
};

export default ForceGraph3DView;
