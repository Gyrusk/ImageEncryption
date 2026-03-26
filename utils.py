import numpy as np
from PIL import Image

def load_image(filepath):
    """
    Loads an image and returns it as a numpy array.
    Ensures the image is in RGB format.
    """
    try:
        img = Image.open(filepath).convert('RGB')
        return np.array(img)
    except Exception as e:
        print(f"Error loading image: {e}")
        return None

def save_image(array, filepath):
    """
    Saves a numpy array as an image.
    """
    try:
        img = Image.fromarray(array.astype('uint8'))
        img.save(filepath)
        return True
    except Exception as e:
        print(f"Error saving image: {e}")
        return False

def flatten_image(image_array):
    """
    Flattens a 3D image array (H, W, Channels) to 1D array.
    """
    return image_array.flatten()

def reshape_image(flat_array, shape):
    """
    Reshapes a 1D array back to original image shape (H, W, Channels).
    """
    return flat_array.reshape(shape)
