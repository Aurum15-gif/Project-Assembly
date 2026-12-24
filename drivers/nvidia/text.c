/* Text for messages: the part of C's printf that NVIDIA's code uses. */
#include "layer.h"

struct output {
    char *start;
    unsigned long room;
    unsigned long length;
};

static void put(struct output *out, char character)
{
    if (out->length + 1 < out->room)
        out->start[out->length] = character;
    out->length++;
}

static void fill(struct output *out, char character, long count)
{
    while (count-- > 0)
        put(out, character);
}

struct form {
    int left, zeros, plus, space, prefix;
    long width, precision;
};

static void put_text(struct output *out, const struct form *form, const char *text)
{
    long length = 0;

    if (text == 0)
        text = "(null)";
    while ((form->precision < 0 || length < form->precision) && text[length])
        length++;
    if (!form->left)
        fill(out, ' ', form->width - length);
    for (long place = 0; place < length; place++)
        put(out, text[place]);
    if (form->left)
        fill(out, ' ', form->width - length);
}

static void put_number(struct output *out, const struct form *form, unsigned long value,
                       unsigned base, int is_upper, const char *sign)
{
    const char *digits = is_upper ? "0123456789ABCDEF" : "0123456789abcdef";
    char number[24];
    long count = 0, zeros, length;

    if (form->prefix && base == 16 && value)
        sign = is_upper ? "0X" : "0x";
    for (; value; value /= base)
        number[count++] = digits[value % base];
    if (count == 0 && form->precision != 0)
        number[count++] = '0';
    zeros = form->precision > count ? form->precision - count : 0;
    length = count + zeros + (sign[0] ? (sign[1] ? 2 : 1) : 0);
    if (form->zeros && !form->left && form->precision < 0 && form->width > length) {
        zeros += form->width - length;
        length = form->width;
    }
    if (!form->left)
        fill(out, ' ', form->width - length);
    while (*sign)
        put(out, *sign++);
    fill(out, '0', zeros);
    while (count)
        put(out, number[--count]);
    if (form->left)
        fill(out, ' ', form->width - length);
}

static long read_number(const char **format, va_list *values)
{
    long number = 0;

    if (**format == '*') {
        ++*format;
        return va_arg(*values, int);
    }
    while (**format >= '0' && **format <= '9')
        number = number * 10 + *(*format)++ - '0';
    return number;
}

int print_into(char *buffer, unsigned long room, const char *format, va_list arguments)
{
    struct output out = { buffer, room, 0 };
    va_list values;

    va_copy(values, arguments);
    for (; *format; format++) {
        struct form form = { .precision = -1 };
        const char *start = format;
        int bytes = 4;

        if (*format != '%') {
            put(&out, *format);
            continue;
        }
        for (format++;; format++) {
            if (*format == '-') form.left = 1;
            else if (*format == '0') form.zeros = 1;
            else if (*format == '+') form.plus = 1;
            else if (*format == ' ') form.space = 1;
            else if (*format == '#') form.prefix = 1;
            else break;
        }
        form.width = read_number(&format, &values);
        if (form.width < 0) {
            form.left = 1;
            form.width = -form.width;
        }
        if (*format == '.') {
            format++;
            form.precision = read_number(&format, &values);
        }
        for (;; format++) {
            if (*format == 'h') bytes /= 2;
            else if (*format == 'l' || *format == 'z' || *format == 'j' || *format == 't') bytes = 8;
            else break;
        }
        switch (*format) {
        case 'd':
        case 'i': {
            long value = bytes == 8 ? va_arg(values, long) : va_arg(values, int);

            if (bytes == 2) value = (short)value;
            if (bytes == 1) value = (signed char)value;
            put_number(&out, &form, value < 0 ? -(unsigned long)value : (unsigned long)value, 10, 0,
                       value < 0 ? "-" : form.plus ? "+" : form.space ? " " : "");
            break;
        }
        case 'u':
        case 'x':
        case 'X':
        case 'o': {
            unsigned long value = bytes == 8 ? va_arg(values, unsigned long) : va_arg(values, unsigned);

            if (bytes < 4) value &= (1ul << bytes * 8) - 1;
            put_number(&out, &form, value, *format == 'u' ? 10 : *format == 'o' ? 8 : 16, *format == 'X', "");
            break;
        }
        case 'p':
            form.prefix = 1;
            put_number(&out, &form, (unsigned long)va_arg(values, void *), 16, 0, "");
            break;
        case 's':
            put_text(&out, &form, va_arg(values, const char *));
            break;
        case 'c': {
            char text[2] = { (char)va_arg(values, int), 0 };

            put_text(&out, &form, text);
            break;
        }
        case '%':
            put(&out, '%');
            break;
        default:
            /* Unknown: show it as it is. The values after it would be wrong. */
            while (*start)
                put(&out, *start++);
            goto end;
        }
    }
end:
    va_end(values);
    if (room)
        buffer[out.length < room ? out.length : room - 1] = 0;
    return (int)out.length;
}
