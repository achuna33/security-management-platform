package com.audit.util;

import org.apache.poi.util.Units;
import org.apache.poi.xwpf.usermodel.XWPFDocument;
import org.apache.poi.xwpf.usermodel.XWPFRun;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.HttpURLConnection;
import java.net.URL;

public class ImageUtils {

    /**
     * Load image from URL and convert to byte array
     * 
     * @param imageUrl URL of the image
     * @return Byte array of the image
     * @throws IOException If there's an error loading the image
     */
    public static byte[] loadImageFromUrl(String imageUrl) throws IOException {
        // Handle internal file paths (/api/files/image/...) by loading directly from
        // filesystem
        if (imageUrl.startsWith("/api/files/image/")) {
            // Extract filename from the URL - remove "/api/files/image/" prefix (17 chars)
            String filename = imageUrl.substring(17);

            // Load from local upload directory
            String uploadFolder = System.getProperty("upload.folder", "./uploads");
            java.nio.file.Path filePath = java.nio.file.Paths.get(uploadFolder).resolve(filename).normalize();

            // Check if file exists and is readable
            if (!java.nio.file.Files.exists(filePath) || !java.nio.file.Files.isReadable(filePath)) {
                throw new IOException(
                        "Internal file not found or not readable: " + filename + " (path: " + filePath + ")");
            }

            // Read file content
            return java.nio.file.Files.readAllBytes(filePath);
        } else if (imageUrl.startsWith("/api/files/")) {
            // Legacy fallback: handle /api/files/{filename} format
            String filename = imageUrl.substring(11); // Remove "/api/files/"

            // Load from local upload directory
            String uploadFolder = System.getProperty("upload.folder", "./uploads");
            java.nio.file.Path filePath = java.nio.file.Paths.get(uploadFolder).resolve(filename).normalize();

            // Check if file exists and is readable
            if (!java.nio.file.Files.exists(filePath) || !java.nio.file.Files.isReadable(filePath)) {
                throw new IOException(
                        "Internal file not found or not readable: " + filename + " (path: " + filePath + ")");
            }

            // Read file content
            return java.nio.file.Files.readAllBytes(filePath);
        } else {
            // Handle external URLs as before
            URL url = new URL(imageUrl);
            HttpURLConnection connection = (HttpURLConnection) url.openConnection();
            connection.setRequestMethod("GET");
            connection.setConnectTimeout(5000);
            connection.setReadTimeout(10000);
            connection.connect();

            int responseCode = connection.getResponseCode();
            if (responseCode != HttpURLConnection.HTTP_OK) {
                throw new IOException("Failed to load image. Response code: " + responseCode);
            }

            try (InputStream inputStream = connection.getInputStream();
                    ByteArrayOutputStream outputStream = new ByteArrayOutputStream()) {
                byte[] buffer = new byte[4096];
                int bytesRead;
                while ((bytesRead = inputStream.read(buffer)) != -1) {
                    outputStream.write(buffer, 0, bytesRead);
                }
                return outputStream.toByteArray();
            } finally {
                connection.disconnect();
            }
        }
    }

    /**
     * Insert image into Word document
     * 
     * @param document   Word document
     * @param run        Text run to insert image after
     * @param imageBytes Byte array of the image
     * @param imageType  Type of the image ("png", "jpg", etc.)
     * @param width      Width of the image in pixels (default: 560px = 14.8cm)
     * @param height     Height of the image in pixels (-1 for auto-height based on
     *                   aspect ratio)
     * @throws IOException If there's an error inserting the image
     */
    public static void insertImage(XWPFDocument document, XWPFRun run, byte[] imageBytes, String imageType, int width,
            int height) throws IOException {
        try (ByteArrayInputStream imageStream = new ByteArrayInputStream(imageBytes)) {
            // Convert pixels to EMUs (English Metric Units)
            int emuWidth = (int) (width * Units.EMU_PER_PIXEL);
            int emuHeight;

            if (height > 0) {
                // Use specified height
                emuHeight = (int) (height * Units.EMU_PER_PIXEL);
            } else {
                // Calculate height based on aspect ratio if width is specified.
                // ImageIO works in headless environments; the old Toolkit/MediaTracker
                // path always threw HeadlessException on the server and degraded
                // every image to a fixed 560x400 box.
                try {
                    java.awt.image.BufferedImage image = javax.imageio.ImageIO
                            .read(new ByteArrayInputStream(imageBytes));
                    int originalWidth = image != null ? image.getWidth() : -1;
                    int originalHeight = image != null ? image.getHeight() : -1;

                    if (originalWidth > 0 && originalHeight > 0 && width > 0) {
                        // Maintain aspect ratio
                        double aspectRatio = (double) originalHeight / originalWidth;
                        emuHeight = (int) (width * aspectRatio * Units.EMU_PER_PIXEL);
                    } else {
                        // Fallback to default height
                        emuHeight = (int) (400 * Units.EMU_PER_PIXEL);
                    }
                } catch (Exception e) {
                    // Fallback to default height if there's any error calculating aspect ratio
                    emuHeight = (int) (400 * Units.EMU_PER_PIXEL);
                }
            }

            // Insert image
            try {
                run.addPicture(imageStream, getImageType(imageType), "image." + imageType, emuWidth, emuHeight);
            } catch (org.apache.poi.openxml4j.exceptions.InvalidFormatException e) {
                throw new IOException("Invalid image format", e);
            }
        }
    }

    /**
     * Get Apache POI image type constant
     * 
     * @param imageType Image type ("png", "jpg", etc.)
     * @return Apache POI image type constant
     */
    private static int getImageType(String imageType) {
        switch (imageType.toLowerCase()) {
            case "png":
                return XWPFDocument.PICTURE_TYPE_PNG;
            case "jpg":
            case "jpeg":
                return XWPFDocument.PICTURE_TYPE_JPEG;
            case "gif":
                return XWPFDocument.PICTURE_TYPE_GIF;
            case "bmp":
                return XWPFDocument.PICTURE_TYPE_BMP;
            default:
                return XWPFDocument.PICTURE_TYPE_PNG;
        }
    }

    /**
     * Extract image extension from URL
     * 
     * @param imageUrl URL of the image
     * @return Image extension
     */
    public static String getImageExtension(String imageUrl) {
        String extension = "png"; // Default extension
        int dotIndex = imageUrl.lastIndexOf('.');
        if (dotIndex != -1 && dotIndex < imageUrl.length() - 1) {
            extension = imageUrl.substring(dotIndex + 1);
            // Remove any query parameters
            int queryIndex = extension.indexOf('?');
            if (queryIndex != -1) {
                extension = extension.substring(0, queryIndex);
            }
        }
        return extension;
    }
}