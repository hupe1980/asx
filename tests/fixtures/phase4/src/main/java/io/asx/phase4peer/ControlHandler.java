package io.asx.phase4peer;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicReference;

import org.bouncycastle.jce.provider.BouncyCastleProvider;

import com.fasterxml.jackson.databind.JsonNode;
import com.helger.mime.IMimeType;
import com.helger.mime.parse.MimeTypeParser;
import com.helger.phase4.CAS4;
import com.helger.phase4.attachment.AS4OutgoingAttachment;
import com.helger.peppolid.IParticipantIdentifier;
import com.helger.phase4.bdew.Phase4BDEWSender;
import com.helger.phase4.cef.Phase4CEFSender;
import com.helger.phase4.crypto.ECryptoKeyAgreementMethod;
import com.helger.phase4.crypto.ECryptoKeyDerivationMethod;
import com.helger.phase4.crypto.ECryptoKeyIdentifierType;
import com.helger.phase4.crypto.ECryptoKeyWrapAlgorithm;
import com.helger.phase4.messaging.http.HttpRetrySettings;
import com.helger.phase4.model.MessageProperty;
import com.helger.phase4.peppol.Phase4PeppolSender;
import com.helger.phase4.profile.bdew.BDEWPMode;
import com.helger.phase4.sender.AbstractAS4UserMessageBuilder;
import com.helger.phase4.sender.EAS4UserMessageSendResult;
import com.helger.phase4.sender.IAS4SignalMessageValidationResultHandler;
import com.sun.net.httpserver.HttpExchange;

/** {@code /control/*}: the harness's handle on phase4 (contracts: container-contract.md). */
final class ControlHandler
{
  private ControlHandler ()
  {}

  static void handle (final HttpExchange ex) throws IOException
  {
    final String sPath = ex.getRequestURI ().getPath ();
    final String sMethod = ex.getRequestMethod ();
    try
    {
      if (sPath.equals ("/control/health") && sMethod.equals ("GET"))
        json (ex, 200, Map.of ("status", "UP"));
      else
        if (sPath.equals ("/control/version") && sMethod.equals ("GET"))
          json (ex, 200, version ());
        else
          if (sPath.equals ("/control/send") && sMethod.equals ("POST"))
            sendMessage (ex);
          else
            if (sPath.equals ("/control/inbox") && sMethod.equals ("GET"))
              json (ex, 200, new ArrayList <> (InboxSpi.INBOX.values ()));
            else
              if (sPath.startsWith ("/control/inbox/") && sMethod.equals ("GET"))
              {
                final Map <String, Object> aEntry = InboxSpi.INBOX.get (sPath.substring ("/control/inbox/".length ()));
                if (aEntry == null)
                  json (ex, 404, Map.of ("error", "not delivered"));
                else
                  json (ex, 200, aEntry);
              }
              else
                json (ex, 404, Map.of ("error", "no such control endpoint"));
    }
    catch (final BadRequest e)
    {
      json (ex, 400, Map.of ("error", e.getMessage ()));
    }
    catch (final Throwable e)
    {
      // An Error too: otherwise the caller waits for an answer that never comes.
      e.printStackTrace ();
      json (ex, 500, Map.of ("error", String.valueOf (e)));
    }
  }

  private static Map <String, Object> version ()
  {
    final Map <String, Object> ret = new LinkedHashMap <> ();
    ret.put ("phase4", PeerApplication.phase4Version ());
    ret.put ("peer", PeerApplication.manifestVersion ());
    ret.put ("java", System.getProperty ("java.version"));
    ret.put ("bouncycastle", new BouncyCastleProvider ().getVersionStr ());
    ret.put ("profiles", new ArrayList <> (PeerApplication.VARIANTS.keySet ()));
    // r3: the container's wall clock, so the harness can refuse a skewed Docker VM clock
    // (WSS4J rejects a wsu:Timestamp more than 60 s in the future).
    ret.put ("nowEpochMillis", Long.valueOf (System.currentTimeMillis ()));
    return ret;
  }

  static final class BadRequest extends Exception
  {
    BadRequest (final String s)
    {
      super (s);
    }
  }

  private static String text (final JsonNode n, final String sField, final boolean bRequired) throws BadRequest
  {
    final JsonNode v = n.get (sField);
    if (v == null || v.isNull ())
    {
      if (bRequired)
        throw new BadRequest ("'" + sField + "' is required");
      return null;
    }
    return v.asText ();
  }

  /**
   * phase4's BDEW sender. "service"/"action" replace the ping and business defaults; the sender lets
   * exactly requestSwitch/confirmSwitch go without a payload.
   */
  private static AbstractAS4UserMessageBuilder <?> bdew (final Variant v,
                                                         final JsonNode aReq,
                                                         final boolean bPing,
                                                         final boolean bEncrypt,
                                                         final String sToUrl,
                                                         final List <AS4OutgoingAttachment.Builder> aPayloads) throws Exception
  {
    final String sService = text (aReq, "service", false);
    final String sAction = text (aReq, "action", false);
    final Phase4BDEWSender.BDEWUserMessageBuilder b = Phase4BDEWSender.builder ()
                                                                      .fromPartyIDType (v.partyIdType)
                                                                      .fromPartyID (v.partyId)
                                                                      .fromRole (CAS4.DEFAULT_INITIATOR_URL)
                                                                      .toPartyIDType (v.partnerPartyIdType)
                                                                      .toPartyID (v.partnerPartyId)
                                                                      .toRole (CAS4.DEFAULT_RESPONDER_URL)
                                                                      .service (sService != null ? sService
                                                                                                 : bPing ? BDEWPMode.SERVICE_TEST
                                                                                                         : BDEWPMode.SERVICE_MARKTPROZESSE)
                                                                      .action (sAction != null ? sAction
                                                                                               : bPing ? BDEWPMode.ACTION_TEST_SERVICE
                                                                                                       : BDEWPMode.ACTION_DEFAULT)
                                                                      .endpointURL (sToUrl);
    // Encryption is on exactly when a receiver certificate is set (AS4CryptParams#isCryptEnabled).
    if (bEncrypt)
    {
      b.receiverCertificate (v.partnerEncCert);
      // Phase4BDEWSender only sets ECDH_ES_KEYWRAP_AES_128 as a key *transport* algorithm with
      // setEncryptSymmetricSessionKey(false) and no key agreement method, so AS4Encryptor writes
      // EncryptedData with an empty ds:KeyInfo and no EncryptedKey. BDEW (AS4-Profil 2.2.6.2.2)
      // needs ECDH-ES key agreement + ConcatKDF + kw-aes128 with the session key wrapped in an
      // xenc:EncryptedKey; the recipient stays X509 SKI (the BDEW builder default for crypt).
      b.cryptParams ()
       .setKeyAgreementMethod (ECryptoKeyAgreementMethod.ECDH_ES)
       .setKeyDerivationMethod (ECryptoKeyDerivationMethod.CONCAT_KDF)
       .setKeyWrapAlgorithm (ECryptoKeyWrapAlgorithm.AES_128)
       .setKeyIdentifierType (ECryptoKeyIdentifierType.X509_SKI_KEY_IDENTIFIER)
       .setEncryptSymmetricSessionKey (true);
    }
    if (!aPayloads.isEmpty ())
    {
      b.payload (aPayloads.get (0), null);
      for (int i = 1; i < aPayloads.size (); ++i)
        b.addAttachment (aPayloads.get (i).compressionGZIP ());
    }
    return b;
  }

  /**
   * phase4's eDelivery sender (four corners). "header" names service, serviceType, action, fromRole,
   * toRole, agreement, conversationId, refToMessageId, originalSender and finalRecipient (each
   * type::value) and "properties" ({name, type, value}).
   */
  private static AbstractAS4UserMessageBuilder <?> cef (final Variant v,
                                                        final JsonNode aReq,
                                                        final boolean bPing,
                                                        final String sToUrl,
                                                        final List <AS4OutgoingAttachment.Builder> aPayloads) throws Exception
  {
    final JsonNode h = aReq.path ("header");
    final String sFromRole = text (h, "fromRole", false);
    final String sToRole = text (h, "toRole", false);
    final Phase4CEFSender.CEFUserMessageBuilder b = Phase4CEFSender.builder ()
                                                                   .senderParticipantID (participant (text (h, "originalSender", true)))
                                                                   .receiverParticipantID (participant (text (h, "finalRecipient", true)))
                                                                   .fromPartyIDType (v.partyIdType)
                                                                   .fromPartyID (v.partyId)
                                                                   .fromRole (sFromRole != null ? sFromRole : CAS4.DEFAULT_INITIATOR_URL)
                                                                   .toPartyIDType (v.partnerPartyIdType)
                                                                   .toPartyID (v.partnerPartyId)
                                                                   .toRole (sToRole != null ? sToRole : CAS4.DEFAULT_RESPONDER_URL)
                                                                   .agreementRef (text (h, "agreement", false))
                                                                   .receiverEndpointDetails (v.partnerEncCert, sToUrl);
    if (bPing)
      b.service (CAS4.DEFAULT_SERVICE_URL).action (CAS4.DEFAULT_ACTION_URL);
    else
      b.service (text (h, "serviceType", false), text (h, "service", true)).action (text (h, "action", true));
    if (h.hasNonNull ("conversationId"))
      b.conversationID (text (h, "conversationId", true));
    if (h.hasNonNull ("refToMessageId"))
      b.refToMessageID (text (h, "refToMessageId", true));
    for (final JsonNode p : h.path ("properties"))
      b.addMessageProperty (MessageProperty.builder ()
                                           .name (text (p, "name", true))
                                           .type (text (p, "type", false))
                                           .value (text (p, "value", true)));
    b.payload (aPayloads.get (0).compressionGZIP ());
    for (int i = 1; i < aPayloads.size (); ++i)
      b.addAttachment (aPayloads.get (i).compressionGZIP ());
    return b;
  }

  private static IParticipantIdentifier participant (final String s) throws BadRequest
  {
    final int i = s.indexOf ("::");
    if (i < 0)
      throw new BadRequest ("'" + s + "' is not type::value");
    return Phase4CEFSender.IF.createParticipantIdentifier (s.substring (0, i), s.substring (i + 2));
  }

  /**
   * phase4's Peppol sender for a complete envelope: header values from the envelope, the seat ids
   * from the certificates. Only the check that the receiver's certificate is OpenPeppol's is off: the
   * run has its own CA.
   */
  private static AbstractAS4UserMessageBuilder <?> peppol (final Variant v, final String sToUrl, final byte [] aSbd) throws Exception
  {
    return Phase4PeppolSender.sbdhBuilder ()
                             .payloadAndMetadata (aSbd)
                             .senderPartyID (v.partyId)
                             .toPartyID (v.partnerPartyId)
                             .receiverEndpointDetails (v.partnerEncCert, sToUrl)
                             .checkReceiverAPCertificate (false);
  }

  private static void sendMessage (final HttpExchange ex) throws Exception
  {
    final JsonNode aReq;
    try (InputStream aIS = ex.getRequestBody ())
    {
      aReq = PeerApplication.JSON.readTree (aIS);
    }
    catch (final IOException e)
    {
      throw new BadRequest ("malformed JSON: " + e.getMessage ());
    }
    final Variant v = PeerApplication.VARIANTS.get (text (aReq, "variant", true));
    if (v == null)
      throw new BadRequest ("unknown variant");
    final String sToUrl = text (aReq, "toUrl", true);
    final String sMessageId = text (aReq, "messageId", true);
    final boolean bPing = aReq.path ("ping").asBoolean (false);
    final boolean bEncrypt = aReq.path ("encrypt").asBoolean (false);
    final List <AS4OutgoingAttachment.Builder> aPayloads = new ArrayList <> ();
    for (final JsonNode p : aReq.path ("payloads"))
    {
      final IMimeType aMT = MimeTypeParser.safeParseMimeType (text (p, "mimeType", true));
      if (aMT == null)
        throw new BadRequest ("bad mimeType");
      aPayloads.add (AS4OutgoingAttachment.builder ()
                                          .data (Base64.getDecoder ().decode (text (p, "base64", true)))
                                          .mimeType (aMT));
    }

    final AtomicReference <byte []> aRaw = new AtomicReference <> ();
    final AtomicReference <String> aRawType = new AtomicReference <> ();
    final AtomicReference <String> aError = new AtomicReference <> ();

    final AbstractAS4UserMessageBuilder <?> b = switch (v.profileId)
    {
      case "bdew" -> bdew (v, aReq, bPing, bEncrypt, sToUrl, aPayloads);
      case "cef" -> cef (v, aReq, bPing, sToUrl, aPayloads);
      case "peppol" -> peppol (v, sToUrl, Base64.getDecoder ().decode (text (aReq.path ("payloads").path (0), "base64", true)));
      default -> throw new BadRequest ("no sender for profile " + v.profileId);
    };
    b.cryptoFactorySign (v.signFactory);
    b.cryptoFactoryCrypt (v.cryptFactory);
    b.messageID (sMessageId);
    b.httpRetrySettings (new HttpRetrySettings ().setMaxRetries (0));
    b.rawResponseConsumer (r -> {
      aRaw.set (r.getResponseContent ());
      if (r.getResponseHeaders () != null)
        aRawType.set (r.getResponseHeaders ().getFirstHeaderValue ("Content-Type"));
    });
    // Informational in phase4: a mismatch is logged and the result stays SUCCESS.
    final List <String> aReceiptCheck = Collections.synchronizedList (new ArrayList <> ());
    b.signalMsgValidationResultHdl (new IAS4SignalMessageValidationResultHandler ()
    {
      public void onSuccess ()
      {
        aReceiptCheck.add ("ok");
      }

      public void onError (final String sErrorMsg)
      {
        aReceiptCheck.add (sErrorMsg);
      }

      public void onNotApplicable ()
      {
        aReceiptCheck.add ("not applicable");
      }
    });
    final EAS4UserMessageSendResult eResult = b.sendMessageAndCheckForReceipt (e -> {
      e.printStackTrace ();
      aError.set (String.valueOf (e));
    });

    final Map <String, Object> aResp = new LinkedHashMap <> ();
    aResp.put ("result", eResult.name ());
    aResp.put ("messageId", sMessageId);
    aResp.put ("receiptBase64", PeerApplication.b64 (aRaw.get ()));
    aResp.put ("receiptContentType", aRawType.get ());
    aResp.put ("receiptCheck", aReceiptCheck);
    aResp.put ("error", aError.get ());
    json (ex, 200, aResp);
  }

  static void json (final HttpExchange ex, final int nStatus, final Object aBody) throws IOException
  {
    PeerApplication.send (ex,
                          nStatus,
                          "application/json",
                          PeerApplication.JSON.writeValueAsString (aBody).getBytes (StandardCharsets.UTF_8));
  }
}
