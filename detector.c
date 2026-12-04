
#include "detector.h"
#include <stdio.h>
#include <stdlib.h>
#include <math.h>
#include <string.h>
#include <dirent.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <unistd.h>


double shannon_entropy(const uint8_t *buf, size_t len)
{
    size_t count[256] = {0};
    double entropy = 0.0;
    double p;

    if (buf == NULL || len == 0)
    {
        return 0.0;
    }

    for (size_t i = 0; i < len; i++)
    {
        count[buf[i]]++;
    }

    for (int i = 0; i < 256; i++)
    {
        if (count[i] > 0)
        {
            p = (double)count[i] / len;
            entropy = entropy - p * log2(p);
        }
    }

    return entropy;
}



int looks_encrypted(const char *path, double threshold)
{
    struct stat info;
    uint8_t *buffer;
    size_t bytes;
    double entropy;

    if (path == NULL)
    {
        return -1;
    }

    if (lstat(path, &info) != 0)
    {
        return -1;
    }

    if (!S_ISREG(info.st_mode))
    {
        return -1;
    }

    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK);

    if (fd < 0)
    {
        return -1;
    }

    if (fstat(fd, &info) != 0 || !S_ISREG(info.st_mode))
    {
        close(fd);
        return -1;
    }

    FILE *file = fdopen(fd, "rb");

    if (file == NULL)
    {
        close(fd);
        return -1;
    }

    buffer = malloc(1024 * 1024);

    if (buffer == NULL)
    {
        fclose(file);
        return -1;
    }

    bytes = fread(buffer, 1, 1024 * 1024, file);

    if (ferror(file))
    {
        free(buffer);
        fclose(file);
        return -1;
    }

    fclose(file);

    if (bytes == 0)
    {
        free(buffer);
        return 0;
    }

    entropy = shannon_entropy(buffer, bytes);

    free(buffer);

    if (entropy >= threshold)
    {
        return 1;
    }

    return 0;
}



size_t scan_dir(const char *dir, double threshold,
                char **flagged, size_t max)
{
    DIR *folder;
    struct dirent *entry;
    struct stat info;
    size_t count = 0;

    if (dir == NULL || flagged == NULL || max == 0)
    {
        return 0;
    }

    if (lstat(dir, &info) != 0 || !S_ISDIR(info.st_mode))
    {
        return 0;
    }

    int fd = open(dir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW);

    if (fd < 0)
    {
        return 0;
    }

    folder = fdopendir(fd);

    if (folder == NULL)
    {
        close(fd);
        return 0;
    }

    while (count < max && (entry = readdir(folder)) != NULL)
    {
        if (strcmp(entry->d_name, ".") == 0 ||
            strcmp(entry->d_name, "..") == 0)
        {
            continue;
        }

        size_t length = strlen(dir) +
                        strlen(entry->d_name) + 2;

        char *path = malloc(length);

        if (path == NULL)
        {
            break;
        }

        if (dir[strlen(dir) - 1] == '/')
        {
            snprintf(path, length, "%s%s",
                     dir, entry->d_name);
        }
        else
        {
            snprintf(path, length, "%s/%s",
                     dir, entry->d_name);
        }

        if (looks_encrypted(path, threshold) == 1)
        {
            flagged[count] = path;
            count++;
        }
        else
        {
            free(path);
        }
    }

    closedir(folder);

    return count;
}
