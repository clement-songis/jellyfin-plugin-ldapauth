using System;
using System.Buffers.Text;
using System.Text;
using ICU4N.Impl;
using Jellyfin.Plugin.LDAP_Auth.Config;
using Microsoft.Extensions.Logging;
using Novell.Directory.Ldap;

namespace Jellyfin.Plugin.LDAP_Auth.Helpers;

/// <summary>
/// Provides utility methods for LDAP.
/// </summary>
public static class LdapUtils
{
    /// <summary>
    /// Sanitizes a string for use in LDAP search filters.
    /// <see href="https://github.com/OWASP/CheatSheetSeries/blob/master/cheatsheets/LDAP_Injection_Prevention_Cheat_Sheet.md">OWASP LDAP Injection Prevention Cheat Sheet</see>.
    /// </summary>
    /// <param name="input">The input string to be sanitized.</param>
    /// <returns>The sanitized input string.</returns>
    public static string SanitizeFilter(string input)
    {
        StringBuilder sanitizedinput = new StringBuilder();

        foreach (char c in input)
        {
            switch (c)
            {
                case '\\':
                    sanitizedinput.Append("\\5c");
                    break;
                case '*':
                    sanitizedinput.Append("\\2a");
                    break;
                case '(':
                    sanitizedinput.Append("\\28");
                    break;
                case ')':
                    sanitizedinput.Append("\\29");
                    break;
                case '\u0000': // Null character
                    sanitizedinput.Append("\\00");
                    break;
                default:
                    sanitizedinput.Append(c);
                    break;
            }
        }

        return sanitizedinput.ToString();
    }

    /// <summary>
    /// Escapes a string for use as an attribute value in a distinguished name.
    /// <see href="https://www.rfc-editor.org/rfc/rfc4514#section-2.4">RFC 4514, section 2.4</see>.
    /// </summary>
    /// <param name="input">The attribute value to be escaped.</param>
    /// <returns>The escaped attribute value.</returns>
    public static string EscapeDnValue(string input)
    {
        StringBuilder escapedInput = new StringBuilder();

        for (int i = 0; i < input.Length; i++)
        {
            char c = input[i];
            switch (c)
            {
                case '"':
                case '+':
                case ',':
                case ';':
                case '<':
                case '=':
                case '>':
                case '\\':
                    escapedInput.Append('\\').Append(c);
                    break;
                case '\u0000':
                    escapedInput.Append("\\00");
                    break;
                case ' ' when i == 0 || i == input.Length - 1:
                case '#' when i == 0:
                    escapedInput.Append('\\').Append(c);
                    break;
                default:
                    escapedInput.Append(c);
                    break;
            }
        }

        return escapedInput.ToString();
    }

    internal static ProfileImageFormat TryDetermineAttributeFormat(LdapAttribute value, ILogger logger)
    {
        logger.LogDebug("Trying to determine ProfileImage Format based on Attribute value");
        var stringValue = value.StringValue;

        foreach (char c in stringValue)
        {
            if (c == 0x7F || (c < 0x20 && c != '\n' && c != '\r' && c != '\t'))
            {
                logger.LogDebug("Attribute value contains non-printable control char 0x{cInt:X}. ImageFormat Binary", Convert.ToInt32(c));
                return ProfileImageFormat.Binary;
            }
        }

        if (Base64.IsValid(stringValue))
        {
            logger.LogDebug("Attribute value was valid Base64. ImageFormat Base64");
            return ProfileImageFormat.Base64;
        }

        logger.LogDebug("Attribute value does not appear to be binary or Base64, looking for URL…");
        if (!Uri.TryCreate(stringValue, UriKind.RelativeOrAbsolute, out var uri))
        {
            throw new InvalidFormatException($"ProfileImage Format detection failed. Attribute value is not a valid URI of any sort. Got: {stringValue}");
        }

        // URI must be absolute for it to contain the Scheme
        if (!uri.IsAbsoluteUri)
        {
            throw new InvalidFormatException($"ProfileImage Format detection failed. Expected absolute URI but attribute value appears to be a relative path. Got: {uri}");
        }

        // We can handle Url schemes as long as its http or https
        if (uri.Scheme != Uri.UriSchemeHttps && uri.Scheme != Uri.UriSchemeHttp)
        {
            throw new InvalidFormatException($"ProfileImage Format detection failed. Attribute value was a valid URI but had an invalid Scheme, expected one of [http, https]. Got: {uri.Scheme}");
        }

        logger.LogDebug("Attribute value was valid URI and scheme was one of (http, https). ImageFormat Url");
        return ProfileImageFormat.Url;
    }
}
