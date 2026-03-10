// ============================================================
// extracteur-texte.ts — conversion d'un fichier en texte brut
//
// Responsabilité : prendre un fichier uploadé par l'utilisateur
// (PDF, Word, Excel, PowerPoint, texte) et retourner son contenu
// sous forme de string exploitable par détecterPII().
//
// Formats supportés :
//   .pdf              → pdfjs-dist
//   .docx             → mammoth
//   .xlsx             → xlsx (SheetJS)
//   .pptx             → jszip (extraction XML)
//   .txt / .csv / .md → API native du navigateur (aucune dépendance)
//
// Dépend de : pdfjs-dist, mammoth, xlsx, jszip
// Passe ses résultats à : detecteur-pii.ts (Bloc 1)
// ============================================================

import * as pdfjsLib from 'pdfjs-dist';
import mammoth from 'mammoth';
import * as XLSX from 'xlsx';
import JSZip from 'jszip';

// Configuration du worker PDF.js
// Le worker tourne dans un thread séparé pour ne pas bloquer l'interface
pdfjsLib.GlobalWorkerOptions.workerSrc = `https://cdnjs.cloudflare.com/ajax/libs/pdf.js/${pdfjsLib.version}/pdf.worker.min.js`;

// ---------------------
// Extracteurs par format
// ---------------------

/**
 * Extrait le texte d'un fichier PDF page par page.
 * Chaque page est séparée par un saut de ligne double.
 */
async function extrairePDF(fichier: File): Promise<string> {
  const buffer = await fichier.arrayBuffer();
  const pdf = await pdfjsLib.getDocument({ data: buffer }).promise;

  const pages: string[] = [];

  for (let i = 1; i <= pdf.numPages; i++) {
    const page = await pdf.getPage(i);
    const contenu = await page.getTextContent();

    // Reconstituer le texte de la page en joignant les fragments
    const textePage = contenu.items
      .map((item: any) => ('str' in item ? item.str : ''))
      .join(' ');

    pages.push(textePage);
  }

  return pages.join('\n\n');
}

/**
 * Extrait le texte d'un fichier Word (.docx).
 * mammoth ignore la mise en forme et retourne uniquement le texte.
 */
async function extraireDOCX(fichier: File): Promise<string> {
  const buffer = await fichier.arrayBuffer();
  const résultat = await mammoth.extractRawText({ arrayBuffer: buffer });
  return résultat.value;
}

/**
 * Extrait le texte d'un fichier Excel (.xlsx).
 * Chaque feuille est traitée séparément, les cellules sont jointes par tabulation.
 * Les feuilles sont séparées par un saut de ligne double.
 */
async function extraireXLSX(fichier: File): Promise<string> {
  const buffer = await fichier.arrayBuffer();
  const classeur = XLSX.read(buffer, { type: 'array' });

  const feuilles: string[] = [];

  for (const nomFeuille of classeur.SheetNames) {
    const feuille = classeur.Sheets[nomFeuille];

    // Convertir la feuille en tableau de tableaux (lignes × colonnes)
    const lignes: string[][] = XLSX.utils.sheet_to_json(feuille, {
      header: 1,       // retourner des tableaux bruts (pas d'objets)
      defval: '',      // valeur par défaut pour les cellules vides
    });

    const texteFeuille = lignes
      .map(ligne => ligne.join('\t'))  // colonnes séparées par tabulation
      .join('\n');

    feuilles.push(`[Feuille : ${nomFeuille}]\n${texteFeuille}`);
  }

  return feuilles.join('\n\n');
}

/**
 * Extrait le texte d'un fichier PowerPoint (.pptx).
 * Un .pptx est en réalité une archive ZIP contenant des fichiers XML.
 * On lit les fichiers slide*.xml et on extrait les balises <a:t> (text runs).
 */
async function extrairePPTX(fichier: File): Promise<string> {
  const buffer = await fichier.arrayBuffer();
  const zip = await JSZip.loadAsync(buffer);

  const slides: string[] = [];

  // Les slides sont dans ppt/slides/slide1.xml, slide2.xml, etc.
  const fichierSlides = Object.keys(zip.files)
    .filter(nom => nom.match(/ppt\/slides\/slide\d+\.xml$/))
    .sort(); // trier pour respecter l'ordre des slides

  for (const nomFichier of fichierSlides) {
    const contenuXML = await zip.files[nomFichier].async('string');

    // Extraire le texte des balises <a:t>...</a:t> (text runs dans le XML OOXML)
    const fragments = [...contenuXML.matchAll(/<a:t[^>]*>([^<]*)<\/a:t>/g)]
      .map(match => match[1])
      .filter(texte => texte.trim().length > 0);

    if (fragments.length > 0) {
      slides.push(fragments.join(' '));
    }
  }

  return slides.join('\n\n');
}

/**
 * Lit un fichier texte brut (.txt, .csv, .md) directement.
 * Aucune bibliothèque nécessaire — on utilise l'API native du navigateur.
 */
async function extraireTexteSimple(fichier: File): Promise<string> {
  return new Promise((resolve, reject) => {
    const lecteur = new FileReader();
    lecteur.onload = () => resolve(lecteur.result as string);
    lecteur.onerror = () => reject(new Error(`Impossible de lire le fichier : ${fichier.name}`));
    lecteur.readAsText(fichier, 'UTF-8');
  });
}

// ---------------------
// API publique
// ---------------------

// Types de fichiers acceptés
export const FORMATS_ACCEPTES = [
  '.pdf',
  '.docx',
  '.xlsx',
  '.pptx',
  '.txt',
  '.csv',
  '.md',
] as const;

// Type utile pour l'attribut "accept" d'un input file HTML
export const ACCEPT_INPUT_FILE = FORMATS_ACCEPTES.join(',');

/**
 * Convertit un fichier uploadé en texte brut exploitable par détecterPII().
 *
 * Utilisation dans un composant :
 *   const texte = await extraireTexte(fichier);
 *   const entités = await détecterPII(texte);
 *
 * @param fichier - le File object reçu depuis un <input type="file"> ou un drag & drop
 * @returns       - le contenu textuel du fichier sous forme de string
 * @throws        - une erreur si le format n'est pas supporté
 */
export async function extraireTexte(fichier: File): Promise<string> {
  const nom = fichier.name.toLowerCase();

  if (nom.endsWith('.pdf'))  return extrairePDF(fichier);
  if (nom.endsWith('.docx')) return extraireDOCX(fichier);
  if (nom.endsWith('.xlsx')) return extraireXLSX(fichier);
  if (nom.endsWith('.pptx')) return extrairePPTX(fichier);

  if (
    nom.endsWith('.txt') ||
    nom.endsWith('.csv') ||
    nom.endsWith('.md')
  ) {
    return extraireTexteSimple(fichier);
  }

  throw new Error(
    `Format non supporté : "${fichier.name}". ` +
    `Formats acceptés : ${FORMATS_ACCEPTES.join(', ')}`
  );
}
