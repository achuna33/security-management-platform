package com.audit.controller;

import com.audit.model.File;
import com.audit.model.User;
import com.audit.service.FileService;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.mock.web.MockMultipartFile;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.test.util.ReflectionTestUtils;

import javax.imageio.ImageIO;
import java.awt.image.BufferedImage;
import java.io.ByteArrayOutputStream;
import java.nio.file.Path;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

class FileControllerSecurityTest {

    @TempDir
    Path uploadDirectory;

    @AfterEach
    void clearSecurityContext() {
        SecurityContextHolder.clearContext();
    }

    @Test
    void acceptsValidPngAndUsesCanonicalFilename() throws Exception {
        FileController controller = configuredController();
        ByteArrayOutputStream output = new ByteArrayOutputStream();
        ImageIO.write(new BufferedImage(2, 2, BufferedImage.TYPE_INT_RGB), "png", output);
        MockMultipartFile file = new MockMultipartFile(
                "file", "payload.svg", "image/png", output.toByteArray());

        ResponseEntity<Map<String, Object>> response = controller.uploadImage(file);

        assertEquals(HttpStatus.OK, response.getStatusCode());
        assertNotNull(response.getBody());
        assertEquals(42L, response.getBody().get("id"));
        assertTrue(((String) response.getBody().get("url")).matches(
                "/api/files/image/[0-9a-f-]{36}\\.png"));
    }

    @Test
    void rejectsSvgEvenWhenFilenameLooksLikeImage() {
        FileController controller = configuredController();
        MockMultipartFile file = new MockMultipartFile(
                "file", "attack.png", "image/png",
                "<svg xmlns=\"http://www.w3.org/2000/svg\"><script>alert(1)</script></svg>".getBytes());

        ResponseEntity<Map<String, Object>> response = controller.uploadImage(file);

        assertEquals(HttpStatus.UNSUPPORTED_MEDIA_TYPE, response.getStatusCode());
    }

    @Test
    void rejectsOversizedImageBeforeWriting() {
        FileController controller = configuredController();
        ReflectionTestUtils.setField(controller, "maxImageSizeBytes", 4L);
        MockMultipartFile file = new MockMultipartFile(
                "file", "large.png", "image/png", new byte[5]);

        ResponseEntity<Map<String, Object>> response = controller.uploadImage(file);

        assertEquals(HttpStatus.PAYLOAD_TOO_LARGE, response.getStatusCode());
    }

    private FileController configuredController() {
        FileController controller = new FileController();
        FileService fileService = mock(FileService.class);
        File savedFile = new File();
        savedFile.setId(42L);
        savedFile.setFileName("payload.svg");
        savedFile.setFileSize(68L);
        savedFile.setFileType("image/png");
        when(fileService.registerStoredFile(
                anyString(), any(Path.class), anyLong(), anyString(), any(User.class)))
                .thenReturn(savedFile);

        User user = new User();
        user.setId(7L);
        user.setUsername("tester");
        SecurityContextHolder.getContext().setAuthentication(
                new UsernamePasswordAuthenticationToken(user, null, user.getAuthorities()));

        ReflectionTestUtils.setField(controller, "fileService", fileService);
        ReflectionTestUtils.setField(controller, "uploadFolder", uploadDirectory.toString());
        ReflectionTestUtils.setField(controller, "maxImageSizeBytes", 5_242_880L);
        ReflectionTestUtils.setField(controller, "maxImagePixels", 40_000_000L);
        return controller;
    }
}
