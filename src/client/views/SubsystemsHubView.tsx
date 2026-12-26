import {
  Binary,
  BookOpen,
  Boxes,
  BrainCircuit,
  Code2,
  Cpu,
  KeyRound,
  Plug,
} from 'lucide-react';
import { useEffect, useState } from 'react';
import { PageBanner, SubTabBar } from '../components/PanelPrimitives';
import { ConnectorsView } from './ConnectorsView';
import { DeveloperView } from './DeveloperView';
import { IntelligenceWorkspaceView } from './IntelligenceWorkspaceView';
import { SaieView } from './SaieView';
import { SdimView } from './SdimView';
import { UbdeView } from './UbdeView';
import { UmadeView } from './UmadeView';

export type SubsystemTab =
  | 'umade'
  | 'ubde'
  | 'connectors'
  | 'intelligence'
  | 'saie'
  | 'sdim'
  | 'developer';

interface SubsystemsHubViewProps {
  initialTab?: SubsystemTab;
  umadeData: any;
  ubdeData: any;
  systems: any[];
  connectorsData: any;
  udideData: any;
  intelligenceData: any;
  gilData: any;
  udcrData: any;
  saieData: any;
  sdimData: any;
  secureElementData: any;
  developerData: any;
  onRefresh: () => Promise<void>;
}

export function SubsystemsHubView({
  initialTab = 'umade',
  umadeData,
  ubdeData,
  systems,
  connectorsData,
  udideData,
  intelligenceData,
  gilData,
  udcrData,
  saieData,
  sdimData,
  secureElementData,
  developerData,
  onRefresh,
}: SubsystemsHubViewProps) {
  const [tab, setTab] = useState<SubsystemTab>(initialTab);

  useEffect(() => {
    setTab(initialTab);
  }, [initialTab]);

  return (
    <div className="space-y-4">
      <PageBanner
        compact
        icon={Boxes}
        title="SoSC Subsystems & Core Engines"
        subtitle="Manage multi-architecture deployment (UMADE/UECTE), Universal Binary Decoding & Encoding (UBDE), connector lifecycles, intelligence & GIL, adaptive SAIE, cryptographic SDIM, and developer contracts."
      />

      <SubTabBar<SubsystemTab>
        active={tab}
        onChange={setTab}
        tabs={[
          { id: 'umade', label: 'Multi-Arch (UECTE)', count: umadeData?.summary?.availableBinaries, icon: Cpu },
          { id: 'ubde', label: 'Binary Engine (UBDE)', count: ubdeData?.stats?.codecCount, icon: Binary },
          { id: 'connectors', label: 'Connectors', count: connectorsData?.connectors?.length, icon: Plug },
          { id: 'intelligence', label: 'Intelligence & GIL', icon: BookOpen },
          { id: 'saie', label: 'SAIE Adaptive', icon: BrainCircuit },
          { id: 'sdim', label: 'SDIM Identity', icon: KeyRound },
          { id: 'developer', label: 'Developer & Schemas', icon: Code2 },
        ]}
      />

      {tab === 'umade' ? <UmadeView data={umadeData} onRefresh={onRefresh} /> : null}

      {tab === 'ubde' ? <UbdeView data={ubdeData} systems={systems} onRefresh={onRefresh} /> : null}

      {tab === 'connectors' ? <ConnectorsView data={connectorsData} onRefresh={onRefresh} /> : null}

      {tab === 'intelligence' ? (
        <IntelligenceWorkspaceView
          udideData={udideData}
          intelligenceData={intelligenceData}
          gilData={gilData}
          udcrData={udcrData}
          onRefresh={onRefresh}
        />
      ) : null}

      {tab === 'saie' ? <SaieView data={saieData} onRefresh={onRefresh} /> : null}

      {tab === 'sdim' ? (
        <SdimView data={sdimData} secureElementData={secureElementData} onRefresh={onRefresh} />
      ) : null}

      {tab === 'developer' ? <DeveloperView data={developerData} onRefresh={onRefresh} /> : null}
    </div>
  );
}
