import { AnalysisAgent } from '../github';
import { InsertVulnerability } from '@shared/schema';
import { aiAnalyzer } from '../ai-analyzer';

/**
 * XML External Entity (XXE) Detection Agent
 * 
 * Identifies XXE vulnerabilities in code that processes XML data.
 * XXE attacks occur when an XML parser processes external entity references
 * in XML input, which can lead to disclosure of confidential data, denial of service,
 * server-side request forgery, port scanning, and other system impacts.
 */
export const XxeDetectionAgent: AnalysisAgent = {
  name: 'XXE Detection',
  description: 'Identifies XML External Entity (XXE) injection vulnerabilities in XML processing code',
  
  async analyzeFile(filePath: string, content: string): Promise<InsertVulnerability[]> {
    const vulnerabilities: InsertVulnerability[] = [];
    
    // Skip files that are unlikely to contain XXE vulnerabilities
    if (!isRelevantFile(filePath, content)) {
      console.log(`XXE Detection Agent: Skipping ${filePath} - not relevant`);
      return vulnerabilities;
    }
    
    console.log(`XXE Detection Agent: Analyzing ${filePath}`);
    
    // Get all lines of the file
    const lines = content.split('\n');
    
    // Check for XML parser configurations that might be vulnerable to XXE
    const xmlParserVulnerabilities = checkXmlParserVulnerabilities(lines, filePath);
    
    console.log(`XXE Detection Agent: Found ${xmlParserVulnerabilities.length} potential vulnerabilities in ${filePath}`);
    
    // Process each vulnerability found - AI enhances but doesn't gate
    for (const vuln of xmlParserVulnerabilities) {
      const vulnerableCode = content.split('\n').slice(vuln.lineStart - 1, vuln.lineEnd).join('\n');
      
      // Try AI enhancement
      try {
        const aiAnalysis = await aiAnalyzer.analyzeCodeForVulnerability(
          vulnerableCode,
          filePath,
          'xxe',
          'Checking for XXE vulnerabilities'
        );
        
        // Use AI analysis to enhance the vulnerability report if available
        if (aiAnalysis.isVulnerable && aiAnalysis.explanation) {
          vuln.description = `XXE vulnerability detected. ${aiAnalysis.explanation}`;
          if (aiAnalysis.remediation) {
            vuln.remediation = aiAnalysis.remediation;
          }
        }
      } catch (error) {
        console.error(`XXE Detection Agent: AI analysis failed for ${filePath}:`, error);
        // Continue with pattern-based vulnerability - AI failure doesn't block reporting
      }
      
      // Always report the vulnerability if pattern matches
      vulnerabilities.push(vuln);
    }
    
    console.log(`XXE Detection Agent: Reporting ${vulnerabilities.length} vulnerabilities in ${filePath}`);
    return vulnerabilities;
  }
};

/**
 * Check if file is relevant for XXE analysis
 */
function isRelevantFile(filePath: string, content: string): boolean {
  // Check file extension - MORE permissive to catch ALL XXE vulnerabilities
  const isRelevantExtension = /\.(java|js|ts|jsx|tsx|py|php|rb|xml|jsp|asp|aspx|cshtml|go|cs|scala|kt|swift|rs)$/i.test(filePath);
  
  // Skip ONLY test files and documentation
  const isTestFile = /(\btest\b|spec|\.test\.|\.spec\.|_test\.|_spec\.)/i.test(filePath);
  const isDocFile = /\.(md|txt|json|yml|yaml|css|scss)$/i.test(filePath);
  
  // More permissive: analyze ANY code file to catch ALL XXE vulnerabilities
  // Don't require XML patterns in advance - check line by line instead
  return isRelevantExtension && !isTestFile && !isDocFile;
}

/**
 * Check if content contains XML processing patterns
 */
function hasXmlContent(content: string): boolean {
  const xmlPatterns = [
    // XML parsing libraries
    /\bxml\b/i,
    /\bDOM\b/i,
    /\bSAX\b/i,
    /\bJDOM\b/i,
    /\bDocumentBuilder\b/i,
    /\bXMLReader\b/i,
    /\bXMLParser\b/i,
    /\bXmlDocument\b/i,
    /\bXMLHttpRequest\b/i,
    /\bSimpleXML\b/i,
    /\bDOMDocument\b/i,
    /\bBeautifulSoup\b/i,
    /\blxml\b/i,
    /\bXML\w*\b/i,
    
    // XML processing functions
    /\.parse\s*\(/i,
    /\.parseXML\s*\(/i,
    /\.loadXML\s*\(/i,
    /\.fromXML\s*\(/i,
    /\.parseString\s*\(/i,
    /\.parse\w*XML\s*\(/i,
    /xml\s*=\s*[^;]+/i,
    
    // Content types
    /application\/xml/i,
    /text\/xml/i,
    /\+xml\b/i,
    
    // XML structure
    /<\?xml/i
  ];
  
  return xmlPatterns.some(pattern => pattern.test(content));
}

/**
 * Check for insecure XML parser configurations
 */
function checkXmlParserVulnerabilities(lines: string[], filePath: string): InsertVulnerability[] {
  const vulnerabilities: InsertVulnerability[] = [];
  
  for (let i = 0; i < lines.length; i++) {
    const lineNumber = i + 1;
    const line = lines[i];
    
    // Skip comments and empty lines
    if (/^\s*(\/\/|#|\/\*|\*|<!--)/.test(line) || line.trim() === '') {
      continue;
    }
    
    let isVulnerable = false;
    let vulnerabilityType = '';
    
    // Get the full file content as a string for context checking
    const fileContent = lines.join('\n');
    
    if (/\.(java|jsp)$/i.test(filePath)) {
      // Java-specific XXE patterns
      if (
        (/DocumentBuilderFactory|SAXParserFactory|XMLInputFactory|SAXBuilder|SAXReader/.test(line) && 
         !/(setFeature|setProperty).*FEATURE_SECURE_PROCESSING/.test(line) &&
         !/(setFeature|setProperty).*DTD/.test(line)) ||
        (/\.parse\s*\(/.test(line) && !/(setFeature|setProperty).*DISALLOW_DTD/.test(fileContent)) ||
        (/\.setValidating\s*\(\s*true\s*\)/.test(line)) ||
        (/\.setExpandEntityReferences\s*\(\s*true\s*\)/.test(line))
      ) {
        isVulnerable = true;
        vulnerabilityType = 'Java XML Parser';
      }
    } else if (/\.(py)$/i.test(filePath)) {
      // Python-specific XXE patterns
      if (
        (/(etree\.parse|ElementTree\.parse|minidom\.parse|pulldom\.parse|sax\.parse)/.test(line) && 
         !/resolve_entities\s*=\s*False/.test(line) &&
         !/no_network\s*=\s*True/.test(line)) ||
        (/lxml\.etree\.parse/.test(line) && !/resolve_entities\s*=\s*False/.test(line)) ||
        (/\.parse\s*\(/.test(line) && !/XMLParser\([^)]*resolve_entities\s*=\s*False/.test(fileContent)) ||
        (/BeautifulSoup\(/.test(line) && /lxml/.test(line))
      ) {
        isVulnerable = true;
        vulnerabilityType = 'Python XML Parser';
      }
    } else if (/\.(php)$/i.test(filePath)) {
      // PHP-specific XXE patterns
      if (
        (/SimpleXML|DOMDocument|XMLReader/.test(line) && 
         !/LIBXML_NOENT/.test(fileContent) && 
         !/libxml_disable_entity_loader\s*\(\s*true\s*\)/.test(fileContent)) ||
        (/->load\s*\(/.test(line) && 
         !/LIBXML_NOENT/.test(fileContent)) ||
        (/simplexml_load_string|simplexml_load_file/.test(line) && 
         !/LIBXML_NOENT/.test(fileContent))
      ) {
        isVulnerable = true;
        vulnerabilityType = 'PHP XML Parser';
      }
    } else if (/\.(js|ts|jsx|tsx)$/i.test(filePath)) {
      // JavaScript/TypeScript-specific XXE patterns
      if (
        (/DOMParser|parseXML|XML\.parse|\.parseXML\s*\(/.test(line) && 
         !/noent\s*:\s*false/.test(fileContent)) ||
        (/libxmljs/.test(line) && !/noent\s*:\s*false/.test(fileContent)) ||
        (/\.parseXml\s*\(/.test(line) && !/noent\s*:\s*false/.test(fileContent)) ||
        (/\.fromXML\s*\(/.test(line) && !/noent\s*:\s*false/.test(fileContent))
      ) {
        isVulnerable = true;
        vulnerabilityType = 'JavaScript XML Parser';
      }
    } else if (/\.(rb)$/i.test(filePath)) {
      // Ruby-specific XXE patterns
      if (
        (/Nokogiri::XML\s*\(/.test(line) && 
         !/noent\s*=\s*false/.test(line) && 
         !/NOENT/.test(line)) ||
        (/REXML::Document\.new\s*\(/.test(line) && 
         !/entity_expansion_limit\s*=\s*0/.test(fileContent))
      ) {
        isVulnerable = true;
        vulnerabilityType = 'Ruby XML Parser';
      }
    }
    
    if (isVulnerable) {
      const startLine = Math.max(1, lineNumber - 3);
      const endLine = Math.min(lines.length, lineNumber + 3);
      const contextCode = lines.slice(startLine - 1, endLine).join('\n');
      
      vulnerabilities.push({
        repositoryId: 0, // Will be set by the caller
        type: 'XML External Entity (XXE)',
        severity: 'critical',
        path: filePath,
        lineStart: startLine,
        lineEnd: endLine,
        vulnerableCode: contextCode,
        remediation: getXxeRemediation(filePath, vulnerabilityType),
        description: `Potentially vulnerable XML parsing detected in ${vulnerabilityType}. XML External Entity (XXE) attacks can lead to file disclosure, server-side request forgery or denial of service.`,
        references: 'https://owasp.org/www-community/vulnerabilities/XML_External_Entity_(XXE)_Processing',
        status: 'open'
      });
    }
  }
  
  return vulnerabilities;
}

/**
 * Get remediation based on language and XML parser
 */
function getXxeRemediation(filePath: string, vulnerabilityType: string): string {
  if (/\.(java|jsp)$/i.test(filePath)) {
    return `Prevent XXE attacks in Java XML parsers by disabling DTDs and external entities:

\`\`\`java
// VULNERABLE CODE
DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
DocumentBuilder builder = factory.newDocumentBuilder();
Document doc = builder.parse(inputStream);

// SECURE CODE
DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();

// Disable XXE
factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
factory.setFeature("http://xml.org/sax/features/external-general-entities", false);
factory.setFeature("http://xml.org/sax/features/external-parameter-entities", false);
factory.setFeature("http://apache.org/xml/features/nonvalidating/load-external-dtd", false);
factory.setXIncludeAware(false);
factory.setExpandEntityReferences(false);

DocumentBuilder builder = factory.newDocumentBuilder();
Document doc = builder.parse(inputStream);

// ALTERNATIVE: If DTDs are needed but XXE is still a concern
DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
factory.setFeature("http://xml.org/sax/features/external-general-entities", false);
factory.setFeature("http://xml.org/sax/features/external-parameter-entities", false);
factory.setFeature("http://apache.org/xml/features/nonvalidating/load-external-dtd", false);
factory.setXIncludeAware(false);
factory.setExpandEntityReferences(false);

// For SAX Parser
SAXParserFactory spf = SAXParserFactory.newInstance();
spf.setFeature("http://xml.org/sax/features/external-general-entities", false);
spf.setFeature("http://xml.org/sax/features/external-parameter-entities", false);
spf.setFeature("http://apache.org/xml/features/nonvalidating/load-external-dtd", false);
SAXParser saxParser = spf.newSAXParser();

// For XMLReader
XMLReader reader = XMLReaderFactory.createXMLReader();
reader.setFeature("http://xml.org/sax/features/external-general-entities", false);
reader.setFeature("http://xml.org/sax/features/external-parameter-entities", false);
reader.setFeature("http://apache.org/xml/features/nonvalidating/load-external-dtd", false);

// For StAX Parser
XMLInputFactory factory = XMLInputFactory.newInstance();
factory.setProperty(XMLInputFactory.SUPPORT_DTD, false);
factory.setProperty("javax.xml.stream.isSupportingExternalEntities", false);
\`\`\`

Best practices for preventing XXE in Java:
1. Disable DTDs completely when possible using disallow-doctype-decl
2. Disable external entities and external DTDs
3. Disable XInclude processing
4. Disable entity expansion
5. Use the latest version of XML parsers and libraries
6. Consider using alternate data formats like JSON when possible`;
  } else if (/\.(py)$/i.test(filePath)) {
    return `Prevent XXE attacks in Python XML parsers:

\`\`\`python
import xml.etree.ElementTree as ET
from lxml import etree
import defusedxml.ElementTree as defused_ET
from defusedxml.minidom import parse as defused_minidom_parse

# VULNERABLE CODE
tree = ET.parse(xml_file)  # Vulnerable to XXE

# SECURE CODE - Option 1: Use defusedxml library (recommended)
tree = defused_ET.parse(xml_file)

doc = defused_minidom_parse(xml_file)

# SECURE CODE - Option 2: For lxml, disable entity resolution
parser = etree.XMLParser(resolve_entities=False, no_network=True, dtd_validation=False)
tree = etree.parse(xml_file, parser)

# SECURE CODE - Option 3: If using ElementTree directly 
# (Note: This doesn't protect against all XXE attacks)
from xml.etree.ElementTree import XMLParser

class CustomElementTree(XMLParser):
    def __init__(self):
        super().__init__()
        # Disable entity resolution
        self.parser.EntityDeclHandler = self.skip_entity_declaration
        
    def skip_entity_declaration(self, *args, **kwargs):
        return

parser = CustomElementTree()
tree = ET.parse(xml_file, parser=parser)
\`\`\`

Best practices for preventing XXE in Python:
1. Use the defusedxml library which is specifically designed to prevent XML vulnerabilities
2. If using lxml, disable entity resolution with resolve_entities=False
3. Disable network access with no_network=True
4. Disable DTD validation when not needed
5. Consider using alternate data formats like JSON when possible
6. Keep XML parsing libraries updated to the latest version`;
  } else if (/\.(php)$/i.test(filePath)) {
    return `Prevent XXE attacks in PHP XML parsers:

\`\`\`php
<?php
// VULNERABLE CODE
$dom = new DOMDocument();
$dom->load($xml_file);  // Vulnerable to XXE

$xml = simplexml_load_string($xml_content);  // Vulnerable to XXE

// SECURE CODE - Option 1: Disable external entities globally
libxml_disable_entity_loader(true);  // PHP < 8.0

$dom = new DOMDocument();
$dom->load($xml_file);

// SECURE CODE - Option 2: Use LIBXML_NOENT flag (combined with loader disabling)
libxml_disable_entity_loader(true);  // PHP < 8.0
$dom = new DOMDocument();
$dom->loadXML($xml_content, LIBXML_NOENT | LIBXML_DTDLOAD);

// SECURE CODE - Option 3: For PHP 8.0+ where libxml_disable_entity_loader is removed
// Use a custom wrapper for XML loading
function safelyLoadXML($xml_content) {
    $previous = libxml_use_internal_errors(true);
    
    $dom = new DOMDocument();
    
    // Suppress entity loading
    $dom->loadXML($xml_content, LIBXML_NONET);
    
    libxml_use_internal_errors($previous);
    return $dom;
}

$dom = safelyLoadXML($xml_content);

// SECURE CODE - Option 4: For SimpleXML
$previous = libxml_use_internal_errors(true);
$xml = simplexml_load_string($xml_content, 'SimpleXMLElement', LIBXML_NOENT | LIBXML_DTDLOAD);
libxml_use_internal_errors($previous);
?>
\`\`\`

Best practices for preventing XXE in PHP:
1. For PHP < 8.0: Use libxml_disable_entity_loader(true)
2. For PHP >= 8.0: Use the LIBXML_NONET flag to prevent network access
3. Use libxml_use_internal_errors to suppress warning messages
4. If DTD processing is required, use a custom validation approach
5. Consider using alternate data formats like JSON when possible
6. Keep PHP and libxml updated to the latest versions`;
  } else if (/\.(js|ts|jsx|tsx)$/i.test(filePath)) {
    return `Prevent XXE attacks in JavaScript/TypeScript XML parsers:

\`\`\`javascript
// VULNERABLE CODE
const parser = new DOMParser();
const xmlDoc = parser.parseFromString(xmlString, "text/xml");  // Browsers handle this safely, but server-side JS might not

// Node.js with libxmljs
const libxml = require('libxmljs');
const xmlDoc = libxml.parseXml(xmlString);  // Potentially vulnerable

// SECURE CODE - Option 1: Use a safer library (e.g., fast-xml-parser)
const { XMLParser } = require('fast-xml-parser');
const options = {
  isArray: (name) => ['entries'].includes(name),
  // Disable entity expansion
  tagValueProcessor: (tagName, tagValue) => {
    if (tagValue && tagValue.includes('&')) {
      // Only allow predefined entities
      return tagValue.replace(/&(?!(amp|lt|gt|apos|quot);)/g, '&amp;');
    }
    return tagValue;
  }
};
const parser = new XMLParser(options);
const jsonObj = parser.parse(xmlString);

// SECURE CODE - Option 2: For libxmljs, disable entities
const libxml = require('libxmljs');
const xmlDoc = libxml.parseXml(xmlString, {
  noent: false,  // Don't substitute entities
  dtdload: false, // Don't load external DTDs
  dtdvalid: false // Don't validate with DTD
});

// SECURE CODE - Option 3: Input validation and sanitization
function sanitizeXml(xmlString) {
  // Remove DOCTYPE declarations
  xmlString = xmlString.replace(/<\\!DOCTYPE[^>]*>/i, '');
  // Remove entity declarations
  xmlString = xmlString.replace(/<\\!ENTITY[^>]*>/i, '');
  return xmlString;
}

const safeXmlString = sanitizeXml(xmlString);
const parser = new DOMParser();
const xmlDoc = parser.parseFromString(safeXmlString, "text/xml");
\`\`\`

Best practices for preventing XXE in JavaScript/Node.js:
1. Use libraries with XXE protection like fast-xml-parser
2. Disable entity expansion when configuring XML parsers
3. Disable DTD processing when not needed
4. Implement proper input validation and sanitization
5. Consider using alternate data formats like JSON when possible
6. Keep XML parsing libraries updated to the latest version
7. Browser DOMParser implementations are generally safe, but server-side XML parsing requires additional care`;
  } else if (/\.(rb)$/i.test(filePath)) {
    return `Prevent XXE attacks in Ruby XML parsers:

\`\`\`ruby
require 'nokogiri'
require 'rexml/document'

# VULNERABLE CODE
doc = Nokogiri::XML(xml_data)  # Vulnerable to XXE

doc = REXML::Document.new(xml_data)  # Potentially vulnerable

# SECURE CODE - Option 1: For Nokogiri
doc = Nokogiri::XML(xml_data) do |config|
  # Disable DTDS
  config.nonet
  # Disable entity expansion
  config.noblanks
  config.noent
end

# Or more simply:
doc = Nokogiri::XML(xml_data, nil, nil, Nokogiri::XML::ParseOptions::NONET | 
                                         Nokogiri::XML::ParseOptions::NOENT)

# SECURE CODE - Option 2: For REXML, limit entity expansion
REXML::Document.entity_expansion_limit = 0
doc = REXML::Document.new(xml_data)

# SECURE CODE - Option 3: Use a custom SAX parser
class MySAXHandler
  include Nokogiri::XML::SAX::Document
  
  def initialize
    @result = []
  end
  
  def result
    @result.join
  end
  
  # Implement SAX handler methods, but skip entity expansion
  def start_element(name, attrs = [])
    # Process elements but not entities
  end
  
  def characters(string)
    @result << string
  end
  
  def end_element(name)
    # Process element end
  end
end

handler = MySAXHandler.new
parser = Nokogiri::XML::SAX::Parser.new(handler)
parser.parse(xml_data)
result = handler.result
\`\`\`

Best practices for preventing XXE in Ruby:
1. For Nokogiri, use the NONET and NOENT options
2. For REXML, set entity_expansion_limit to 0
3. Consider using a SAX parser for better control
4. Implement proper input validation and sanitization
5. Consider using alternate data formats like JSON when possible
6. Keep XML parsing libraries updated to the latest version`;
  } else {
    // Generic remediation
    return `Prevent XXE attacks by following these best practices:

1. Disable DOCTYPE declarations when possible
2. Disable external entity resolution
3. Disable DTD processing if not required
4. Use libraries with built-in XXE protection
5. Keep XML processing libraries updated
6. Implement proper input validation
7. Consider using safer alternatives like JSON
8. Configure XML parsers securely with entity expansion limits
9. Apply the principle of least privilege
10. Use language-specific secure configurations:

Example secure XML processing pattern:
\`\`\`
// Pseudo-code with secure settings
parser = createXMLParser()
parser.disableExternalEntities()
parser.disableDTD()
parser.setEntityExpansionLimit(0)
parser.disableXInclude()
result = parser.parse(input)
\`\`\`

Always refer to language-specific documentation for secure XML parsing, as implementation details vary significantly.`;
  }
}