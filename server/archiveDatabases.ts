import { calculateRiskAssessment } from '../src/utils/cybertrace';
import type {
  AuditLogEntry,
  Complaint,
  Indicator,
  RiskAssessmentRecord,
  RiskFactorInput,
} from '../src/types/cybertrace';
import {
  getMeta,
  insertAuditLog,
  runWithDatabase,
  setMeta,
  upsertComplaint,
  upsertIndicator,
  upsertRiskAssessment,
  type DatabaseId,
} from './db';

interface ArchiveSeedCase {
  complaint: Complaint;
  factors: RiskFactorInput;
  sourceCitation: string;
  indicators?: Indicator[];
}

interface ArchiveDefinition {
  id: Exclude<DatabaseId, 'default'>;
  seedKey: string;
  cases: ArchiveSeedCase[];
}

const ARCHIVE_DEFINITIONS: ArchiveDefinition[] = [
  {
    id: 'banking_fraud',
    seedKey: 'archive_seeded_banking_fraud_v1',
    cases: [
      {
        complaint: {
          id: 'ARC-BF-2018-01',
          ncrpAckNo: 'PUBLIC-RECORD-RBI-2018-COSMOS',
          title: 'Cosmos Co-operative Bank ATM Switch & SWIFT Cyber Heist (Pune)',
          category: 'Malware Distribution',
          complainant: 'Cosmos Co-operative Bank Ltd.',
          station: 'Pune City Police SIT (with RBI & CERT-In)',
          reportedAt: '2018-08-11 10:00',
          amountInr: 944200000,
          status: 'Closed',
          severity: 'Critical',
          riskScore: 0,
          assignedTo: 'Public Case Archive (RBI / Pune City Police SIT)',
          sourceFile: 'Public Record — Pune City Police SIT / RBI / CERT-In',
          sourcePlatform: 'Publicly Documented Case Archive',
          stateName: 'Maharashtra',
          districtName: 'Pune',
          crimeAdditionalInfo:
            'Between August 11 and August 13, 2018, malware compromised the bank ATM switch server and routed card transactions through an unauthorized proxy switch bypassing the Core Banking System. Over 12,000 international cloned Visa/RuPay card transactions (~INR 78 crore) occurred across 28 countries alongside 2,849 domestic transactions (~INR 2.5 crore), followed on August 13 by an unauthorized SWIFT transfer of INR 13.92 crore to ALM Trading Limited at Hang Seng Bank, Hong Kong.',
          suspectDetails:
            'No fabricated personal identifiers stored. Documented institutional beneficiary named in public investigation: ALM Trading Limited (Hang Seng Bank, Hong Kong). Case investigated by Pune City Police Special Investigation Team with RBI and CERT-In technical support.',
          narrative:
            'Publicly documented cyber heist at Cosmos Co-operative Bank Ltd., Pune (August 2018). Total reported loss: INR 94.42 crore across cloned Visa/RuPay debit card withdrawals (28 countries) and an unauthorized SWIFT transfer to ALM Trading Limited at Hang Seng Bank, Hong Kong. Investigated by Pune City Police SIT, Reserve Bank of India (RBI), and CERT-In. No unverified phone numbers, URLs, or personal identifiers have been added.',
        },
        factors: {
          domainAgeRisk: 20,
          phishingSignalScore: 45,
          financialFraudScore: 100,
          infrastructureOverlapScore: 85,
          multiVictimReportsScore: 95,
        },
        sourceCitation: 'Public Record — Pune City Police SIT / RBI / CERT-In (August 2018)',
      },
      {
        complaint: {
          id: 'ARC-BF-2016-02',
          ncrpAckNo: 'PUBLIC-RECORD-CBI-2016-UBI',
          title: 'Union Bank of India SWIFT Cyber Heist Attempt (Mumbai)',
          category: 'Phishing Portal',
          complainant: 'Union Bank of India',
          station: 'Central Bureau of Investigation (CBI) / RBI Review',
          reportedAt: '2016-07-01 09:30',
          amountInr: 12000000000,
          status: 'Closed',
          severity: 'Critical',
          riskScore: 0,
          assignedTo: 'Public Case Archive (CBI / RBI)',
          sourceFile: 'Public Record — CBI / RBI Enforcement Review',
          sourcePlatform: 'Publicly Documented Case Archive',
          stateName: 'Maharashtra',
          districtName: 'Mumbai',
          crimeAdditionalInfo:
            'In July 2016, attackers targeted overseas Nostro accounts of Union Bank of India using fraudulent SWIFT messages initiated after a phishing/malware-laced email was opened by a staff member. Attempted diversion totaled approximately USD 171 million (~INR 1,200 crore). Prompt internal detection, manual checks, and international banking coordination enabled rapid recovery of the funds.',
          suspectDetails:
            'No personal identifiers fabricated. Case probed by the Central Bureau of Investigation (CBI). RBI subsequently imposed a monetary penalty in 2019 citing cybersecurity framework compliance gaps.',
          narrative:
            'Publicly documented attempted SWIFT cyber heist against Union Bank of India (July 2016), involving ~USD 171 million (~INR 1,200 crore attempted, recovered via timely detection and international coordination). Initial intrusion vector reported as a phishing/malware email targeting bank personnel. Probed by CBI and reviewed by RBI.',
        },
        factors: {
          domainAgeRisk: 30,
          phishingSignalScore: 88,
          financialFraudScore: 100,
          infrastructureOverlapScore: 70,
          multiVictimReportsScore: 60,
        },
        sourceCitation: 'Public Record — CBI Investigation / RBI Enforcement Release (2016–2019)',
      },
      {
        complaint: {
          id: 'ARC-BF-2024-03',
          ncrpAckNo: 'PUBLIC-RECORD-IFSO-2024-WAZIRX',
          title: 'WazirX Multisig Digital Asset Exchange Hack (2024)',
          category: 'Investment Scam',
          complainant: 'WazirX (Zanmai Labs)',
          station: 'Delhi Police Special Cell — IFSO Unit',
          reportedAt: '2024-07-18 13:00',
          amountInr: 20000000000,
          status: 'Under Investigation',
          severity: 'Critical',
          riskScore: 0,
          assignedTo: 'Public Case Archive (Delhi Police IFSO)',
          sourceFile: 'Public Record — Delhi Police Special Cell (IFSO) FIR',
          sourcePlatform: 'Publicly Documented Case Archive',
          stateName: 'Delhi',
          districtName: 'New Delhi',
          crimeAdditionalInfo:
            'On July 18, 2024, approximately USD 230 million (~INR 2,000 crore) in digital assets (including Shiba Inu, Ether, and Matic) was drained from a multisig wallet managed with custody partner Liminal Custody via a manipulated smart contract upgrade displaying mismatched interface data. A formal FIR was registered with the Delhi Police Special Cell IFSO unit.',
          suspectDetails:
            'Publicly reported investigation updates note money-mule tracking via bank accounts and an arrest in West Bengal involving a fake account sold via Telegram. No unverified handles, wallet strings, or phone numbers are included.',
          narrative:
            'Publicly documented digital-asset heist affecting WazirX (Zanmai Labs) on July 18, 2024. Estimated loss: ~USD 230 million (~INR 2,000 crore). Attack manipulated a multisig smart-contract upgrade involving custody provider Liminal Custody. Investigated under FIR by Delhi Police Special Cell — Intelligence Fusion & Strategic Operations (IFSO) Unit; reporting references mule-account onboarding via Telegram.',
        },
        factors: {
          domainAgeRisk: 25,
          phishingSignalScore: 70,
          financialFraudScore: 100,
          infrastructureOverlapScore: 80,
          multiVictimReportsScore: 95,
        },
        indicators: [
          {
            id: 'ARC-BF-IND-01',
            caseId: 'ARC-BF-2024-03',
            type: 'Social Media',
            value: 'Telegram (documented mule-account onboarding channel; specific handle not publicly verified)',
            confidence: 'Medium',
            source: 'Analyst Added',
            status: 'Verified',
            firstSeen: '2024-07-18',
          },
        ],
        sourceCitation: 'Public Record — Delhi Police Special Cell (IFSO) FIR (July 2024)',
      },
    ],
  },
  {
    id: 'digital_arrest',
    seedKey: 'archive_seeded_digital_arrest_v1',
    cases: [
      {
        complaint: {
          id: 'ARC-DA-2024-01',
          ncrpAckNo: 'PUBLIC-RECORD-LDN-2024-OSWAL',
          title: 'SP Oswal / Vardhman Group Digital Arrest Extortion (Ludhiana)',
          category: 'Identity Impersonation',
          complainant: 'SP Oswal (Chairman, Vardhman Group)',
          station: 'Ludhiana Cyber Crime Police Station & ED',
          reportedAt: '2024-08-28 11:15',
          amountInr: 70000000,
          status: 'Under Investigation',
          severity: 'Critical',
          riskScore: 0,
          assignedTo: 'Public Case Archive (Ludhiana Cyber Crime PS / ED)',
          sourceFile: 'Public Record — Ludhiana Cyber Crime PS / ED Press Releases',
          sourcePlatform: 'Publicly Documented Case Archive',
          stateName: 'Punjab',
          districtName: 'Ludhiana',
          crimeAdditionalInfo:
            'Between August 28 and August 31, 2024, fraudsters extorted INR 7 crore from industrialist SP Oswal through a sustained "digital arrest" video-call scheme impersonating law-enforcement and judicial authorities. Multiple bank transfers were coerced under fabricated legal threats before the complaint was filed.',
          suspectDetails:
            'No unverified phone numbers or individual suspect identities added. Initial FIR registered by Ludhiana Cyber Crime Police Station with arrests reported in September–October 2024; parallel money-laundering investigation conducted by the Enforcement Directorate (ED).',
          narrative:
            'Publicly documented digital arrest extortion case filed by SP Oswal (Chairman, Vardhman Group), Ludhiana, Punjab (August 28–31, 2024). Reported loss: INR 7 crore. Fraudsters impersonated law-enforcement officials over video calls to coerce fund transfers. Investigated jointly by Ludhiana Cyber Crime Police Station and the Enforcement Directorate (ED).',
        },
        factors: {
          domainAgeRisk: 15,
          phishingSignalScore: 80,
          financialFraudScore: 95,
          infrastructureOverlapScore: 60,
          multiVictimReportsScore: 70,
        },
        sourceCitation: 'Public Record — Ludhiana Cyber Crime PS / Enforcement Directorate (2024)',
      },
      {
        complaint: {
          id: 'ARC-DA-2023-02',
          ncrpAckNo: 'PUBLIC-RECORD-CBI-2023-CHAKRA2-TS',
          title: 'CBI Operation Chakra-II — Microsoft & Amazon Tech-Support Impersonation',
          category: 'Identity Impersonation',
          complainant: 'Joint Referral — Microsoft & Amazon',
          station: 'Central Bureau of Investigation (CBI) with FBI, Interpol & FIU',
          reportedAt: '2023-10-19 06:00',
          amountInr: 0,
          status: 'Under Investigation',
          severity: 'High',
          riskScore: 0,
          assignedTo: 'Public Case Archive (CBI / FBI / Interpol / FIU)',
          sourceFile: 'Public Record — CBI / PIB Press Release (Operation Chakra-II)',
          sourcePlatform: 'Publicly Documented Case Archive',
          stateName: 'Multi-State',
          districtName: 'Delhi / UP / KA / PB / HR / WB',
          crimeAdditionalInfo:
            'On October 19, 2023, the CBI conducted coordinated searches across 72–76 locations in Delhi, Uttar Pradesh, Karnataka, Punjab, Haryana, and West Bengal targeting illicit call centers impersonating Microsoft and Amazon technical support. Operations used deceptive pop-up alerts and fake helplines targeting victims in the United States, United Kingdom, Canada, Germany, Australia, and Spain. Aggregate monetary loss was not publicly quantified in a single INR figure (recorded as 0 / undisclosed).',
          suspectDetails:
            'Joint intelligence action executed by CBI with the FBI (USA), Interpol, and India Financial Intelligence Unit (FIU). No fabricated call-center phone numbers or personal names included.',
          narrative:
            'Publicly documented enforcement operation under CBI Operation Chakra-II (October 2023) targeting transnational call centers masquerading as Microsoft and Amazon technical support. Coordinated searches across multiple Indian states in collaboration with FBI, Interpol, and FIU. Aggregate loss is not publicly quantified (stored as 0).',
        },
        factors: {
          domainAgeRisk: 40,
          phishingSignalScore: 90,
          financialFraudScore: 40,
          infrastructureOverlapScore: 90,
          multiVictimReportsScore: 95,
        },
        sourceCitation: 'Public Record — CBI / PIB Press Release, Operation Chakra-II (Oct 2023)',
      },
      {
        complaint: {
          id: 'ARC-DA-2023-03',
          ncrpAckNo: 'PUBLIC-RECORD-CBI-2023-CHAKRA2-CM',
          title: 'CBI Operation Chakra-II — Cross-Border Crypto-Mining Fraud Ring',
          category: 'Investment Scam',
          complainant: 'Financial Intelligence Unit (FIU) Referral',
          station: 'Central Bureau of Investigation (CBI) / FIU',
          reportedAt: '2023-10-19 06:30',
          amountInr: 1000000000,
          status: 'Under Investigation',
          severity: 'Critical',
          riskScore: 0,
          assignedTo: 'Public Case Archive (CBI / FIU)',
          sourceFile: 'Public Record — CBI / PIB Press Release (Operation Chakra-II)',
          sourcePlatform: 'Publicly Documented Case Archive',
          stateName: 'Multi-State',
          districtName: 'Pan-India Investigation',
          crimeAdditionalInfo:
            'Action initiated alongside CBI Operation Chakra-II in October 2023 based on intelligence received from the Financial Intelligence Unit (FIU). Investigators uncovered a fraudulent cryptocurrency-mining investment scheme with cross-border links that defrauded Indian citizens of an estimated INR 100 crore. Multiple bank accounts were frozen and servers/digital devices seized.',
          suspectDetails:
            'No fabricated wallet addresses or suspect names stored. Official action documented in CBI / PIB public release citing FIU intelligence referral.',
          narrative:
            'Publicly documented crypto-mining investment fraud ring investigated under CBI Operation Chakra-II (October 2023) following an FIU referral. Estimated loss to Indian victims: INR 100 crore. Enforcement actions included freezing bank accounts and seizing digital infrastructure with cross-border links.',
        },
        factors: {
          domainAgeRisk: 35,
          phishingSignalScore: 70,
          financialFraudScore: 95,
          infrastructureOverlapScore: 80,
          multiVictimReportsScore: 90,
        },
        sourceCitation: 'Public Record — CBI / FIU Press Release, Operation Chakra-II (Oct 2023)',
      },
    ],
  },
  {
    id: 'infra_ransomware',
    seedKey: 'archive_seeded_infra_ransomware_v1',
    cases: [
      {
        complaint: {
          id: 'ARC-IR-2022-01',
          ncrpAckNo: 'PUBLIC-RECORD-CERTIN-2022-AIIMS',
          title: 'AIIMS New Delhi Hospital Ransomware Attack (2022)',
          category: 'Malware Distribution',
          complainant: 'AIIMS New Delhi',
          station: 'CERT-In / National Informatics Centre (NIC)',
          reportedAt: '2022-11-23 07:00',
          amountInr: 0,
          status: 'Closed',
          severity: 'Critical',
          riskScore: 0,
          assignedTo: 'Public Case Archive (CERT-In / NIC)',
          sourceFile: 'Public Record — CERT-In / MoHFW / NIC Incident Advisory',
          sourcePlatform: 'Publicly Documented Case Archive',
          stateName: 'Delhi',
          districtName: 'New Delhi',
          crimeAdditionalInfo:
            'On November 23, 2022, a ransomware attack disrupted e-Hospital services at All India Institute of Medical Sciences (AIIMS), New Delhi, including OPD appointments, registration, billing, and admission/discharge workflows. Operations reverted temporarily to manual procedures while CERT-In, NIC, and law-enforcement agencies secured servers and restored data. No ransom payment was confirmed (direct monetary loss recorded as 0).',
          suspectDetails:
            'No fabricated attacker handles, IPs, or ransom wallet addresses included. Incident response led by CERT-In and National Informatics Centre (NIC) with law-enforcement support.',
          narrative:
            'Publicly documented ransomware attack affecting AIIMS New Delhi on November 23, 2022. Hospital digital services (OPD, registration, billing, admission/discharge) were temporarily disrupted and patient records placed at risk. Responded to by CERT-In and NIC. No confirmed ransom paid.',
        },
        factors: {
          domainAgeRisk: 15,
          phishingSignalScore: 60,
          financialFraudScore: 25,
          infrastructureOverlapScore: 85,
          multiVictimReportsScore: 95,
        },
        sourceCitation: 'Public Record — CERT-In / NIC / Ministry of Health Advisory (Nov 2022)',
      },
      {
        complaint: {
          id: 'ARC-IR-2019-02',
          ncrpAckNo: 'PUBLIC-RECORD-NPCIL-2019-KKNPP',
          title: 'Kudankulam Nuclear Power Plant (KKNPP) Dtrack Malware Intrusion (2019)',
          category: 'Malware Distribution',
          complainant: 'NPCIL — Kudankulam NPP (Tamil Nadu)',
          station: 'CERT-In / Nuclear Power Corporation of India (NPCIL)',
          reportedAt: '2019-10-29 12:00',
          amountInr: 0,
          status: 'Closed',
          severity: 'High',
          riskScore: 0,
          assignedTo: 'Public Case Archive (CERT-In / NPCIL)',
          sourceFile: 'Public Record — NPCIL Press Statement / CERT-In (Oct 2019)',
          sourcePlatform: 'Publicly Documented Case Archive',
          stateName: 'Tamil Nadu',
          districtName: 'Tirunelveli',
          crimeAdditionalInfo:
            'In September–October 2019, malware identified in public threat research as Dtrack (attributed by researchers to the Lazarus Group) compromised a standalone administrative network computer at the Kudankulam Nuclear Power Plant (KKNPP). NPCIL confirmed that the air-gapped critical plant control and reactor operational networks remained completely unaffected and secure.',
          suspectDetails:
            'Public attribution by external researchers links Dtrack to the Lazarus Group. No fabricated C2 IP addresses or domains have been stored in this record.',
          narrative:
            'Publicly documented administrative-network intrusion at Kudankulam Nuclear Power Plant (NPCIL, Tamil Nadu) disclosed October 29, 2019. Dtrack malware affected an isolated administrative system while air-gapped reactor operational controls remained unaffected. Investigated by CERT-In and NPCIL.',
        },
        factors: {
          domainAgeRisk: 15,
          phishingSignalScore: 55,
          financialFraudScore: 10,
          infrastructureOverlapScore: 90,
          multiVictimReportsScore: 50,
        },
        sourceCitation: 'Public Record — NPCIL Press Statement / CERT-In (October 2019)',
      },
      {
        complaint: {
          id: 'ARC-IR-2020-03',
          ncrpAckNo: 'PUBLIC-RECORD-BLR-2020-BIGBASKET',
          title: 'BigBasket 20 Million Customer Data Breach (Bengaluru, 2020)',
          category: 'Identity Impersonation',
          complainant: 'BigBasket',
          station: 'Cyber Crime Cell, Bengaluru',
          reportedAt: '2020-10-30 14:00',
          amountInr: 0,
          status: 'Closed',
          severity: 'High',
          riskScore: 0,
          assignedTo: 'Public Case Archive (Cyber Crime Cell, Bengaluru)',
          sourceFile: 'Public Record — BigBasket Public Disclosure / Bengaluru Cyber Crime Cell',
          sourcePlatform: 'Publicly Documented Case Archive',
          stateName: 'Karnataka',
          districtName: 'Bengaluru',
          crimeAdditionalInfo:
            'In October 2020, approximately 20 million (~2 crore) customer records from BigBasket (~15 GB SQL dump) were reportedly offered for sale on dark-web marketplaces for roughly USD 40,000. Exposed fields reportedly included customer names, email addresses, phone numbers, postal addresses, dates of birth, IP addresses, and Django SHA-1 password hashes. Per BigBasket public statements, financial/payment card data was not compromised.',
          suspectDetails:
            'Complaint filed with Cyber Crime Cell, Bengaluru. No customer records, personal emails, phones, or leaked hashes are stored in CYBERTRACE.',
          narrative:
            'Publicly documented data breach impacting ~20 million BigBasket user accounts (disclosed October–November 2020). Roughly 15 GB database dump offered on underground forums; company stated payment card details remained unaffected. Complaint lodged with Cyber Crime Cell, Bengaluru.',
        },
        factors: {
          domainAgeRisk: 20,
          phishingSignalScore: 50,
          financialFraudScore: 25,
          infrastructureOverlapScore: 65,
          multiVictimReportsScore: 95,
        },
        sourceCitation: 'Public Record — BigBasket Disclosure / Cyber Crime Cell Bengaluru (2020)',
      },
    ],
  },
];

export function seedArchiveDatabases(): void {
  for (const archive of ARCHIVE_DEFINITIONS) {
    runWithDatabase(archive.id, () => {
      if (getMeta(archive.seedKey) === 'true') {
        return;
      }

      for (const entry of archive.cases) {
        const riskCalc = calculateRiskAssessment(entry.factors);
        const complaint: Complaint = {
          ...entry.complaint,
          riskScore: riskCalc.score,
          severity: riskCalc.severity,
        };
        upsertComplaint('production', complaint);

        const riskRecord: RiskAssessmentRecord = {
          caseId: complaint.id,
          factors: entry.factors,
          calculatedScore: riskCalc.score,
          calculatedSeverity: riskCalc.severity,
          assessedBy: 'Deterministic Risk Engine (Public Case Archive)',
          assessedAt: complaint.reportedAt,
          verificationStatus: 'Verified by Investigator',
          aiConfidence: 'High',
        };
        upsertRiskAssessment('production', riskRecord);

        if (entry.indicators) {
          for (const ind of entry.indicators) {
            upsertIndicator('production', ind);
          }
        }

        const audit: AuditLogEntry = {
          id: `ARC-AUD-${complaint.id}`,
          timestamp: complaint.reportedAt,
          actor: 'CYBERTRACE Archive Loader',
          role: 'System',
          action: 'Complaint Registered',
          caseId: complaint.id,
          summary: `Loaded verified publicly documented case record (${entry.sourceCitation}). No unverified personal indicators fabricated.`,
        };
        insertAuditLog('production', audit);
      }

      setMeta(archive.seedKey, 'true');
    });
  }
}
