package com.codeaudit.code_audit_backend.utils;

import org.w3c.dom.Document;
import org.xml.sax.EntityResolver;
import org.xml.sax.ErrorHandler;
import org.xml.sax.InputSource;
import org.xml.sax.SAXException;
import org.xml.sax.SAXParseException;

import javax.xml.XMLConstants;
import javax.xml.parsers.DocumentBuilder;
import javax.xml.parsers.DocumentBuilderFactory;
import javax.xml.parsers.ParserConfigurationException;
import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.StringReader;

public final class SafeXmlParser {

    private static final EntityResolver EMPTY_ENTITY_RESOLVER = new EntityResolver() {
        @Override
        public InputSource resolveEntity(String publicId, String systemId) {
            InputSource source = new InputSource(new StringReader(""));
            source.setPublicId(publicId);
            source.setSystemId(systemId);
            return source;
        }
    };

    private static final ErrorHandler QUIET_ERROR_HANDLER = new ErrorHandler() {
        @Override
        public void warning(SAXParseException exception) throws SAXException {
            throw exception;
        }

        @Override
        public void error(SAXParseException exception) throws SAXException {
            throw exception;
        }

        @Override
        public void fatalError(SAXParseException exception) throws SAXException {
            throw exception;
        }
    };

    private SafeXmlParser() {
    }

    public static Document parse(byte[] bytes) throws ParserConfigurationException, IOException, SAXException {
        if (bytes == null) {
            return null;
        }
        return newDocumentBuilder().parse(new ByteArrayInputStream(bytes));
    }

    public static DocumentBuilder newDocumentBuilder() throws ParserConfigurationException {
        DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
        configure(factory);
        DocumentBuilder builder = factory.newDocumentBuilder();
        builder.setEntityResolver(EMPTY_ENTITY_RESOLVER);
        builder.setErrorHandler(QUIET_ERROR_HANDLER);
        return builder;
    }

    private static void configure(DocumentBuilderFactory factory) throws ParserConfigurationException {
        factory.setNamespaceAware(false);
        factory.setExpandEntityReferences(false);
        try {
            factory.setXIncludeAware(false);
        } catch (UnsupportedOperationException ignored) {
            // Older parsers may not expose XInclude; external entities are still disabled below.
        }
        factory.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true);
        factory.setFeature("http://xml.org/sax/features/external-general-entities", false);
        factory.setFeature("http://xml.org/sax/features/external-parameter-entities", false);
        setOptionalFeature(factory, "http://apache.org/xml/features/nonvalidating/load-external-dtd", false);
        setOptionalAttribute(factory, XMLConstants.ACCESS_EXTERNAL_DTD, "");
        setOptionalAttribute(factory, XMLConstants.ACCESS_EXTERNAL_SCHEMA, "");
    }

    private static void setOptionalFeature(
            DocumentBuilderFactory factory,
            String feature,
            boolean value) throws ParserConfigurationException {
        try {
            factory.setFeature(feature, value);
        } catch (ParserConfigurationException ex) {
            throw ex;
        } catch (RuntimeException ignored) {
            // Keep parsing compatible with alternate XML providers.
        }
    }

    private static void setOptionalAttribute(DocumentBuilderFactory factory, String attribute, String value) {
        try {
            factory.setAttribute(attribute, value);
        } catch (IllegalArgumentException ignored) {
            // Attribute is JAXP-provider specific.
        }
    }
}
