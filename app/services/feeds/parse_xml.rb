module Feeds
  # Feedjira's SAX backend (sax-machine) parses with entity replacement
  # enabled, so a DTD could declare external entities that libxml2 resolves
  # (XXE). Feeds never need a DTD, so any document that declares one is refused.
  class ParseXml
    class UnsafeXmlError < StandardError; end

    DTD_MARKER = /<!(?:DOCTYPE|ENTITY)/i

    def self.call(xml)
      raise UnsafeXmlError, "XML document type declarations are not allowed" if declares_dtd?(xml)

      Feedjira.parse(xml)
    end

    # The byte scan catches plain declarations cheaply; the Nokogiri pass
    # (no entity substitution, no DTD loading, no network) catches ones hidden
    # behind an alternative encoding.
    def self.declares_dtd?(xml)
      return false unless xml.is_a?(String)
      return true if xml.b.match?(DTD_MARKER)

      document = Nokogiri::XML(xml, nil, nil, Nokogiri::XML::ParseOptions::DEFAULT_XML)
      document.internal_subset.present? || document.external_subset.present?
    end
  end
end
