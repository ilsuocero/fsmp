#!/usr/bin/env node
/**
 * Builds synchronized FSMP-RESERVED-SKELETONS-v1 blocklists across:
 *   - crates/fsmp-identity/src/reserved_skeletons.txt
 *   - server-node/src/reserved-skeletons.js
 *   - android-app/web/src/reserved-skeletons.js
 *
 * Merges the existing curated brand/TLD list with a multilingual institutional,
 * civic, banking, postal, law-enforcement, judicial, tax, healthcare,
 * diplomatic, certified-mail, and security/admin vocabulary across 35+ languages.
 */
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const rootDir = path.resolve(__dirname, '..');

const rustPath = path.join(rootDir, 'crates/fsmp-identity/src/reserved_skeletons.txt');
const nodePath = path.join(rootDir, 'server-node/src/reserved-skeletons.js');
const webPath = path.join(rootDir, 'android-app/web/src/reserved-skeletons.js');

function labelSkeleton(s) {
  return String(s || '')
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9]/g, '')
    .replace(/vv/g, 'w')
    .replace(/rn/g, 'm')
    .replace(/0/g, 'o')
    .replace(/1/g, 'l')
    .replace(/i/g, 'l');
}

const MULTILINGUAL_INSTITUTIONAL_TERMS = [
  // Government / State / Ministry / Parliament (35+ languages & romanizations)
  'gov', 'government', 'governo', 'gobierno', 'gouvernement', 'regierung', 'overheid',
  'rzad', 'vlada', 'guvern', 'kormany', 'regering', 'regjering', 'hallitus', 'valitsus',
  'valdibas', 'vyriausybe', 'hukumet', 'kyvernisi', 'pravitelstvo', 'uryad', 'hukuma',
  'dowlat', 'dowla', 'memshala', 'sarkar', 'shasan', 'hukumat', 'pemerintah', 'kerajaan',
  'chinhphu', 'serikali', 'zhengfu', 'seifu', 'jeongbu',
  'state', 'stato', 'estado', 'etat', 'staat', 'panstwo', 'statul', 'stat', 'valstis',
  'valstybe', 'riik', 'devlet', 'kratos', 'gosudarstvo', 'derzhava', 'darzhava', 'dawla',
  'medina', 'rajya', 'negara', 'nhanuoc', 'taifa', 'guojia', 'kokka', 'gukka',
  'ministry', 'ministero', 'ministerio', 'ministere', 'ministerium', 'ministerie',
  'ministerstwo', 'ministerul', 'miniszterium', 'ministeriet', 'ministerio', 'ministeri',
  'ministeerium', 'ministrija', 'ministerija', 'ministarstvo', 'bakanlik', 'bakanligi',
  'ypourgeio', 'ministerstvo', 'wizara', 'wizarat', 'vezarat', 'misrad', 'mantralaya',
  'kementerian', 'bo', 'buwei', 'shocho', 'bucheo',
  'parliament', 'parlamento', 'parlement', 'parlament', 'bundestag', 'bundesrat', 'sejm',
  'senate', 'senato', 'senado', 'senat', 'congress', 'congresso', 'congreso', 'duma',
  'majlis', 'knesset', 'sansad', 'parliamen', 'yihui', 'kokkai', 'gukhoe',
  'presidency', 'presidenza', 'presidencia', 'presidence', 'prasidentschaft', 'prezident',
  'kanzleramt', 'chancery', 'cancelleria', 'prefettura', 'prefecture', 'prefectura',

  // Municipality / City Hall / Region / Province
  'municipality', 'municipio', 'municipalidad', 'municipalite', 'comune', 'commune',
  'mairie', 'rathaus', 'stadthaus', 'stadt', 'gemeinde', 'gemeente', 'stadhuis',
  'ayuntamiento', 'alcaldia', 'camara', 'prefeitura', 'urzad', 'gmina', 'miasto',
  'radnice', 'magistrat', 'primarie', 'onkormanyzat', 'varoshaza', 'kommun', 'kommune',
  'kunta', 'vald', 'linnavalitsus', 'pasvaldiba', 'savivaldybe', 'opcina', 'opstina',
  'obcina', 'belediye', 'dimos', 'dimarcheio', 'meriya', 'gorod', 'baladiya', 'baladiyya',
  'shahrdari', 'iriya', 'nagarpalika', 'kotamadya', 'kecamatan', 'kelurahan', 'ubnd',
  'manispaa', 'shizhengfu', 'shiyakusho', 'sicheong', 'regione', 'provincia', 'region',
  'prefeitura', 'anagrafe', 'stadocivile', 'statocivile', 'catasto',

  // Banking / Central Bank / Treasury / Finance
  'bank', 'banking', 'banca', 'banco', 'banque', 'sparkasse', 'volksbank', 'banka',
  'pank', 'pankki', 'bankas', 'trapeza', 'banki', 'masrif', 'masraf', 'bankasi', 'yinhang',
  'ginko', 'eunhaeng', 'nganhang', 'benki',
  'centralbank', 'bancacentrale', 'bancaditalia', 'bce', 'ecb', 'fed', 'federalreserve',
  'bundesbank', 'banquedefrance', 'bancodeespana', 'bancoestado', 'bancocentral',
  'treasury', 'tesoro', 'tesoreria', 'tresor', 'schatzamt', 'skarb', 'pokladna', 'trezorerie',
  'kincstar', 'hazine', 'tamieio', 'kaznacheystvo', 'khazina', 'khazaneh', 'otzar',
  'kosa', 'perbendaharaan', 'khobac', 'zaimu', 'caizheng', 'finanze', 'finances', 'finanzen',
  'finanzas', 'maliye', 'finance', 'iban', 'sepa', 'swift', 'bic',

  // Postal Services / Certified Mail
  'post', 'posta', 'poste', 'posteitaliane', 'postaitaliana', 'postal', 'postoffice',
  'laposte', 'deutschepost', 'royalmail', 'usps', 'correos', 'correios', 'poczta',
  'ceskaposta', 'slovenskaposta', 'postaromana', 'magyarposta', 'postnord', 'posten',
  'posti', 'omniva', 'postnl', 'bpost', 'swisspost', 'austrianpost', 'ptt', 'elta',
  'pochta', 'poshta', 'barid', 'albarid', 'doar', 'dakghar', 'posindonesia', 'posmalaysia',
  'buudien', 'youzheng', 'yubin', 'ucheguk', 'posta',
  'pec', 'postacertificata', 'certifiedmail', 'registeredmail', 'einschreiben',
  'recommande', 'certificado', 'raccomandata', 'spid', 'cie', 'eidas', 'pagopa', 'ioapp',

  // Police / Gendarmerie / Customs / Emergency / Military
  'police', 'polizia', 'policia', 'polizei', 'politie', 'policja', 'policie', 'politia',
  'rendorseg', 'polis', 'politi', 'poliisi', 'politsei', 'policija', 'astynomia',
  'politsiya', 'polisiya', 'shurta', 'shorta', 'mishtara', 'pulisi', 'kepolisian',
  'congan', 'jingcha', 'gongan', 'keisatsu', 'gyeongchal',
  'carabinieri', 'questura', 'commissariato', 'guardiadifinanza', 'gendarmerie',
  'guardiacivil', 'policianacional', 'bundespolizei', 'kriminalpolizei', 'interpol',
  'europol', 'fbi', 'cia', 'nsa', 'mi5', 'mi6', 'mossad', 'vigilidelfuoco', 'firedept',
  'pompiers', 'feuerwehr', 'bomberos', 'ambulance', 'ambulanza', 'emergenza', 'emergency',
  'customs', 'dogana', 'doganale', 'aduana', 'douane', 'zoll', 'douane', 'gumruk',
  'teloneio', 'tamozhnya', 'mytnytsya', 'jamarek', 'gumarik', 'mekhes', 'seema',
  'beacukai', 'haiquan', 'haiguan', 'zeikan', 'segwan', 'forush',
  'army', 'esercito', 'armee', 'bundeswehr', 'ejercito', 'defensa', 'difesa', 'defense',
  'ministryofdefense', 'nato', 'otan', 'onu', 'un',

  // Courts / Justice / Prosecutor / Notary
  'court', 'courthouse', 'tribunale', 'tribunal', 'corte', 'cortecostituzionale',
  'cassazione', 'gericht', 'amtsgericht', 'bundesgericht', 'rechtbank', 'sad', 'soud',
  'sud', 'judecatorie', 'birosag', 'domstol', 'domstolen', 'tuomioistuin', 'kohus',
  'tiesa', 'teismas', 'mahkeme', 'dikastirio', 'mahkama', 'dadgah', 'beitmishpat',
  'adalat', 'nyayalaya', 'pengadilan', 'mahkamah', 'toaan', 'fayuan', 'saibansho', 'beobwon',
  'justice', 'giustizia', 'justicia', 'justiz', 'justitie', 'sprawiedliwosc', 'spravedlnost',
  'justitie', 'adalet', 'dikaiosyni', 'yustitsiya', 'adliya', 'tzedek',
  'procura', 'prosecutor', 'staatsanwaltschaft', 'parquet', 'fiscalia', 'prokuratura',
  'notary', 'notaio', 'notaire', 'notar', 'notario', 'notariat', 'avvocatura',

  // Tax / Revenue / Social Security
  'tax', 'taxes', 'fisco', 'fiscale', 'agenziaentrate', 'agenziadelleentrate',
  'agenziariscossione', 'equitalia', 'inps', 'inail', 'irs', 'hmrc', 'impots', 'dgfip',
  'urssaf', 'finanzamt', 'elster', 'steuer', 'hacienda', 'aeat', 'agenciatributaria',
  'receitafederal', 'belastingdienst', 'urzadskarbowy', 'skatteverket', 'skatteetaten',
  'skat', 'vero', 'maksuamet', 'vid', 'vmi', 'porezna', 'vergi', 'eforia', 'aade',
  'nalog', 'fns', 'podatkova', 'dariba', 'maliyat', 'rashuthamisim', 'aaykar',
  'pajak', 'cukai', 'thue', 'shuiwu', 'zeimusho', 'guksecheong',
  'socialsecurity', 'previdenza', 'seguridadsocial', 'securitesociale', 'krankenkasse',
  'pension', 'pensioni', 'pensione', 'welfare',

  // Healthcare / Hospitals / Emergency Public Agencies
  'hospital', 'ospedale', 'hopital', 'krankenhaus', 'ziekenhuis', 'szpital', 'nemocnice',
  'spital', 'korhaz', 'sjukhus', 'sykehus', 'sairaala', 'haigla', 'slimnica', 'ligonine',
  'bolnica', 'hastane', 'nosokomeio', 'bolnitsa', 'likarnya', 'mustashfa', 'bimarestan',
  'beitkholim', 'aspatal', 'rumahsakit', 'benhvien', 'hospitali', 'yiyuan', 'byoin', 'byeongwon',
  'sanita', 'salute', 'health', 'sante', 'gesundheit', 'salud', 'saude', 'nhs', 'asl',
  'ausl', 'asst', 'iss', 'cdc', 'who', 'oms', 'ema', 'fda', 'aifa',

  // Embassy / Consulate / Diplomacy
  'embassy', 'ambasciata', 'ambassade', 'botschaft', 'embajada', 'embaixada', 'ambasada',
  'velvyslanectvi', 'nagykovetseg', 'ambassad', 'suurlahetysto', 'buyukelcilik',
  'presveia', 'posolstvo', 'safara', 'sefaret', 'shagrirut', 'dutabas', 'kedutaan',
  'daisuguan', 'dashiguan', 'taishikan', 'daesagwan', 'ubalozi',
  'consulate', 'consolato', 'consulat', 'konsulat', 'consulado', 'konsolosluk',
  'proxeneio', 'konsulstvo', 'qunsuliya', 'konsulat', 'lingshiguan', 'ryojikan', 'yeongsagwan',

  // Protocol / Trust / Security / Phishing Lures
  'fsmp', 'official', 'ufficiale', 'officiel', 'offiziell', 'oficial', 'oficjalny',
  'oficialni', 'hivatalos', 'officiell', 'offisiell', 'virallinen', 'resmi', 'episimos',
  'ofitsialny', 'ofitsiinyi', 'rasmi', 'rishmi', 'adhikarik', 'zhengshi', 'koshiki', 'gongsik',
  'verified', 'verificato', 'verifie', 'gepruft', 'geprueft', 'verificado', 'verifie',
  'authority', 'autorita', 'autorite', 'behorde', 'behoerde', 'autoridad', 'autoridade',
  'admin', 'administrator', 'amministrazione', 'sysadmin', 'root', 'superuser',
  'postmaster', 'hostmaster', 'webmaster', 'abuse', 'noreply', 'donotreply',
  'security', 'sicurezza', 'securite', 'sicherheit', 'seguridad', 'seguranca',
  'guvenlik', 'asfaleia', 'bezopasnost', 'amn', 'amniyat', 'suraksha', 'keamanan',
  'anquan', 'anzen', 'boan',
  'support', 'supporto', 'helpdesk', 'assistenza', 'service', 'servizio', 'cliente', 'clienti',
  'billing', 'fatturazione', 'fatture', 'fattura', 'invoice', 'invoices', 'rechnung',
  'facture', 'factura', 'pagamenti', 'pagamento', 'payments', 'payment', 'pecmail', 'certmail',
  'trust', 'registry', 'registro', 'directory', 'relay', 'cds', 'domain', 'dominio',
  'login', 'signin', 'signup', 'verify', 'verification', 'verifica', 'password', 'recovery',
  'recupero', 'account', 'accounts', 'wallet', 'crypto', 'kyc', 'aml', 'alert', 'alerts',
];

const ALLOW_LIST_MUST_NOT_BLOCK = [
  'postalibera',
  'celeste',
  'lince',
  'alpha',
  'beta',
  'other',
  'stellanova',
  'aurora',
  'panda',
  'arcobaleno',
  'vento',
  'sole',
  'mare',
  'bosco',
];

const existing = fs
  .readFileSync(rustPath, 'utf8')
  .split(/\r?\n/)
  .map((l) => l.trim())
  .filter(Boolean);

const merged = new Set();
for (const item of existing) {
  const skel = labelSkeleton(item);
  if (skel.length >= 2) merged.add(skel);
}
for (const term of MULTILINGUAL_INSTITUTIONAL_TERMS) {
  const skel = labelSkeleton(term);
  if (skel.length >= 2) merged.add(skel);
}

for (const allowed of ALLOW_LIST_MUST_NOT_BLOCK) {
  const skel = labelSkeleton(allowed);
  if (merged.has(skel)) {
    throw new Error(`ERROR: Allowed fantasy domain base '${allowed}' (skeleton '${skel}') is blocked!`);
  }
}

const sorted = [...merged].sort();

const rustContent = `${sorted.join('\n')}\n`;
const jsContent =
  `// Auto-generated from crates/fsmp-identity/src/reserved_skeletons.txt (FSMP-RESERVED-SKELETONS-v1).\n` +
  `// Do not edit manually; keep identical across Rust, server-node, and android-app/web.\n` +
  `export const RESERVED_SKELETONS = new Set([\n` +
  sorted.map((s) => `  '${s}',`).join('\n') +
  `\n]);\n`;

fs.writeFileSync(rustPath, rustContent, 'utf8');
fs.writeFileSync(nodePath, jsContent, 'utf8');
fs.writeFileSync(webPath, jsContent, 'utf8');

console.log(
  `Built FSMP-RESERVED-SKELETONS-v1: ${existing.length} existing -> ${sorted.length} total skeletons (+${sorted.length - existing.length})`,
);
